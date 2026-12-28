using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Directories;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;

namespace AuthServer.Core.Users;

/// <param name="Id">A given id, for imports and seeding: it becomes the user's <c>sub</c>. Null: a new one.</param>
/// <param name="Language">A BCP 47 tag; null for the tenant's default.</param>
/// <param name="MfaRequired">The user's own requirement of a second factor (ADR-0028).</param>
public sealed record NewUser(
    string Email, string? FirstName, string? LastName, string? Language = null, Guid? Id = null, bool IsAdministrator = false,
    bool MfaRequired = false);

/// <summary>
/// What to change on a user (ADR-0007). A null member stays as it is; an empty name or language clears it. The email address can't be
/// cleared.
/// </summary>
/// <param name="MfaRequired">The user's own requirement of a second factor (ADR-0028).</param>
public sealed record UserChanges(
    string? Email = null, string? FirstName = null, string? LastName = null, string? Language = null, bool? MfaRequired = null);

/// <param name="Query">Matched anywhere in the email address, the first name or the last name, ignoring case.</param>
/// <param name="Cursor">The previous page's <see cref="UserPage.Next"/>.</param>
public sealed record UserSearch(
    string? Query = null, UserStatus? Status = null, Guid? Cursor = null, int Limit = UserAdminService.DefaultPageSize);

/// <param name="Next">The cursor for the next page; null on the last one.</param>
public sealed record UserPage(IReadOnlyList<User> Items, Guid? Next);

/// <summary>
/// What administrators and the admin API do to a tenant's users (ADR-0004, ADR-0007): create them, without a password, search, change,
/// disable, enable and erase them. Every operation acts in the current tenant only.
/// </summary>
public sealed partial class UserAdminService(
    UserManager<User> userManager,
    SessionService sessions,
    IUserLockStore locks,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    IUserErasureStore erasure,
    IDirectoryStore directories,
    AuditService audit,
    IEmailSender emailSender,
    EmailComposer emailComposer,
    ILogger<UserAdminService> logger,
    TimeProvider timeProvider)
{
    public const int MaxNameLength = 100;
    public const int MaxLanguageLength = 35;
    public const int MaxSearchLength = 100;
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 200;

    /// <summary>The store's error code when a given id is taken, in any tenant: ids are unique on the whole server.</summary>
    public const string DuplicateIdErrorCode = "DuplicateUserId";

    public static readonly AdminError EmailTaken = new("user.email_taken", "A user with this email address already exists.");
    public static readonly AdminError IdTaken = new("user.id_taken", "This id is already taken.");
    public static readonly AdminError Invalid = new("validation_failed", "The user is not valid.");

    /// <summary>The user's own requirement of a second factor in audit events: in <c>fields</c>, and with what it now is (ADR-0028).</summary>
    private const string MfaRequiredField = "mfa_required";

    /// <summary>The admin API doesn't change AuthServer's own administrators: the console does (ADR-0004).</summary>
    public static readonly AdminError Protected = new("user.protected", "This user administers AuthServer: manage them in the console.");

    /// <summary>What's wrong with a new user, before anything is stored; empty when nothing is.</summary>
    public IReadOnlyList<string> Check(NewUser input)
    {
        ArgumentNullException.ThrowIfNull(input);
        var email = input.Email?.Trim() ?? string.Empty;
        var errors = Validate(email, input.FirstName, input.LastName, input.Language, input.Id);
        errors.AddRange(UserNameErrors(email));
        return errors;
    }

    /// <summary>Creates a user with no password: they set one through an invitation.</summary>
    public Task<AdminResult<User>> CreateAsync(NewUser input, CancellationToken cancellationToken = default) =>
        CreateAsync(input, password: null, emailConfirmed: false, prepare: null, cancellationToken);

    /// <summary>
    /// Seeding (ADR-0009): creates a user with the password a seed file gives, under the password rules (ADR-0024), and with their address
    /// verified when the file says so, in one write. Only Core's seeding calls it: administrators never set a user's password.
    /// A password needs a verified address (ADR-0020): the seed file's reader refuses the rest, so one reaching here is a bug.
    /// </summary>
    internal Task<AdminResult<User>> CreateWithPasswordAsync(
        NewUser input, string? password, bool emailConfirmed, CancellationToken cancellationToken = default)
    {
        if (password is not null && !emailConfirmed)
            throw new ArgumentException("A seeded password needs a verified address (ADR-0020).", nameof(emailConfirmed));
        return CreateAsync(input, password, emailConfirmed, prepare: null, cancellationToken);
    }

    /// <summary>
    /// Creates a user whom an identity provider signed in for the first time (ADR-0030), with no password, and with their address
    /// confirmed: the caller checked that the provider vouches for it, and links them to it next.
    /// </summary>
    internal Task<AdminResult<User>> CreateFromProviderAsync(NewUser input) =>
        CreateAsync(input, password: null, emailConfirmed: true, prepare: null, CancellationToken.None);

    /// <summary>
    /// Creates a user for the tenant's directory (ADR-0032), with their link to it, in one save: with no password, and with an address
    /// that nothing proves yet. Not <paramref name="active"/>: disabled from the start, by the directory. Only
    /// <see cref="DirectoryService"/> calls it, once it has checked what the directory sent.
    /// </summary>
    internal async Task<AdminResult<User>> CreateFromDirectoryAsync(
        NewUser input, DirectoryLink link, bool active, CancellationToken cancellationToken)
    {
        try
        {
            var result = await CreateAsync(input, password: null, emailConfirmed: false, prepare: user =>
            {
                link.UserId = user.Id;
                link.DisabledByDirectory = !active;
                user.DisabledAt = active ? null : user.CreatedAt;
                directories.AddWithNextSave(link);
            }, cancellationToken);
            if (result.Succeeded && !active)
                await audit.RecordAsync(new AuditRecord(AuditActions.UserDisabled, AuditSubject.User(result.Value!.Id)));
            return result;
        }
        finally
        {
            directories.Forget(link);
        }
    }

    /// <summary>What the password rules (ADR-0024) say of <paramref name="password"/> for this new user, as error codes.</summary>
    internal async Task<IReadOnlyList<string>> PasswordErrorsAsync(NewUser input, string password)
    {
        var email = input.Email?.Trim() ?? string.Empty;
        var user = new User
        {
            UserName = email,
            Email = email,
            FirstName = input.FirstName?.Trim() ?? string.Empty,
            LastName = input.LastName?.Trim() ?? string.Empty,
        };
        var codes = new List<string>();
        foreach (var validator in userManager.PasswordValidators)
            codes.AddRange((await validator.ValidateAsync(userManager, user, password)).Errors.Select(error => error.Code));
        return codes;
    }

    // prepare changes the new user, or adds what goes with them, right before their one save.
    private async Task<AdminResult<User>> CreateAsync(
        NewUser input, string? password, bool emailConfirmed, Action<User>? prepare, CancellationToken cancellationToken)
    {
        var email = input.Email?.Trim() ?? string.Empty;
        var errors = Check(input);
        if (errors.Count > 0)
            return AdminResult<User>.Failure(Invalid, errors);

        if (input.Id is { } id && await userManager.FindByIdAsync(id.ToString()) is not null)
            return AdminResult<User>.Failure(IdTaken);

        if (await userManager.FindByEmailAsync(email) is not null)
            return AdminResult<User>.Failure(EmailTaken);

        var user = new User
        {
            UserName = email,
            Email = email,
            FirstName = input.FirstName?.Trim() ?? string.Empty,
            LastName = input.LastName?.Trim() ?? string.Empty,
            Language = string.IsNullOrWhiteSpace(input.Language) ? null : input.Language.Trim(),
            IsAdministrator = input.IsAdministrator,
            MfaRequired = input.MfaRequired,
            EmailConfirmed = emailConfirmed,
            CreatedAt = timeProvider.GetUtcNow(),
        };
        if (input.Id is { } givenId)
            user.Id = givenId;

        cancellationToken.ThrowIfCancellationRequested();
        prepare?.Invoke(user);
        var result = password is null ? await userManager.CreateAsync(user) : await userManager.CreateAsync(user, password);
        if (result.Succeeded)
        {
            // Not whether they administer AuthServer: the admin API reads events, and never returns that flag (ADR-0004).
            await audit.RecordAsync(new AuditRecord(AuditActions.UserCreated, AuditSubject.User(user.Id),
                Data: user.MfaRequired ? new Dictionary<string, string> { [MfaRequiredField] = "true" } : null));
            return AdminResult<User>.Success(user);
        }

        // Codes, not Identity's descriptions: those can quote the email address. The store reports what the checks above couldn't
        // see: an id taken in another tenant, or a user created by another request in between.
        if (result.Errors.Any(error => error.Code == DuplicateIdErrorCode))
            return AdminResult<User>.Failure(IdTaken);
        if (result.Errors.Any(error => error.Code == DirectoryService.DuplicateUserNameErrorCode))
            return AdminResult<User>.Failure(DirectoryService.UserNameTaken);

        var passwordErrors = result.Errors.Where(error => error.Code.StartsWith("Password", StringComparison.Ordinal)).Select(error => error.Code);
        if (passwordErrors.Any())
            return AdminResult<User>.Failure(Invalid, $"The password doesn't meet the server's rules: {string.Join(", ", passwordErrors)}.");

        return result.Errors.Any(error => error.Code is "DuplicateEmail" or "DuplicateUserName")
            ? AdminResult<User>.Failure(EmailTaken)
            : AdminResult<User>.Failure(Invalid, "The email address is not valid.");
    }

    public Task<User?> FindAsync(Guid id) => userManager.FindByIdAsync(id.ToString());

    public Task<User?> FindByEmailAsync(string email) => userManager.FindByEmailAsync(email.Trim());

    /// <summary>
    /// The tenant's users, oldest first (ids are version 7), optionally filtered. A page holds at most <see cref="UserSearch.Limit"/>
    /// users; erased users never appear.
    /// </summary>
    public async Task<AdminResult<UserPage>> SearchAsync(UserSearch search, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(search);
        var errors = new List<string>();
        var term = search.Query?.Trim();
        if (term?.Length > MaxSearchLength)
            errors.Add($"A search is at most {MaxSearchLength} characters long.");
        if (search.Status is { } status && !Enum.IsDefined(status))
            errors.Add("Unknown status.");
        if (search.Limit is < 1 or > MaxPageSize)
            errors.Add($"The limit is between 1 and {MaxPageSize}.");
        if (errors.Count > 0)
            return AdminResult<UserPage>.Failure(Invalid, errors);

        var users = userManager.Users;
        users = search.Status switch
        {
            UserStatus.Disabled => users.Where(user => user.DisabledAt != null),
            UserStatus.Invited => users.Where(user => user.DisabledAt == null && user.PasswordHash == null && !user.HasExternalLogin),
            UserStatus.Active => users.Where(user => user.DisabledAt == null && (user.PasswordHash != null || user.HasExternalLogin)),
            _ => users,
        };

        if (!string.IsNullOrEmpty(term))
        {
            // The stored normalized email is upper case (Identity's normalizer); names are compared in upper case too.
            var upper = term.ToUpperInvariant();
            users = users.Where(user => user.NormalizedEmail!.Contains(upper)
                || user.FirstName.ToUpper().Contains(upper)
                || user.LastName.ToUpper().Contains(upper));
        }

        if (search.Cursor is { } cursor)
            users = users.Where(user => user.Id.CompareTo(cursor) > 0);

        var query = users.OrderBy(user => user.Id).Take(search.Limit + 1);
        // The EF Core store's queries are async-enumerable; this keeps the call off a blocking database read.
        var found = query is IAsyncEnumerable<User> asyncQuery ? await asyncQuery.ToListAsync(cancellationToken) : [.. query];

        var more = found.Count > search.Limit;
        var items = more ? found.GetRange(0, search.Limit) : found;
        return AdminResult<UserPage>.Success(new UserPage(items, more ? items[^1].Id : null));
    }

    /// <summary>
    /// Whether <see cref="UpdateAsync"/> would change the user's address to <paramref name="email"/>: the same address in another case,
    /// or with spaces around it, doesn't. A page that asks for more before an address change (ADR-0011) asks on this answer. A null
    /// <paramref name="email"/> counts as a change, though <see cref="UpdateAsync"/> leaves the address: a gate on this answer is
    /// never narrower than the change.
    /// </summary>
    public bool ChangesEmail(User user, string? email)
    {
        ArgumentNullException.ThrowIfNull(user);
        return !string.Equals(userManager.NormalizeEmail(email?.Trim()), userManager.NormalizeEmail(user.Email), StringComparison.Ordinal);
    }

    /// <summary>
    /// Changes a user's names, language, email address or own requirement of a second factor. A new address is unverified, and the user
    /// name follows it: the user signs in again only after verifying it, and their sessions, tokens and pending links end now
    /// (ADR-0007). A verified old address is told (ADR-0011). The same address in another case changes nothing. The requirement ends
    /// nothing itself and leaves the stamp alone (ADR-0028): sessions and refresh tokens from a password alone are refused as they're
    /// next used, and the others go on.
    /// </summary>
    public async Task<AdminResult<User>> UpdateAsync(User user, UserChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(changes);

        var email = changes.Email?.Trim();
        var errors = Validate(email ?? user.Email ?? string.Empty, changes.FirstName, changes.LastName, changes.Language, id: null);
        if (email is not null)
            errors.AddRange(UserNameErrors(email));
        if (errors.Count > 0)
            return AdminResult<User>.Failure(Invalid, errors);

        var emailChanged = email is not null && ChangesEmail(user, email);
        if (emailChanged && await userManager.FindByEmailAsync(email!) is { } other && other.Id != user.Id)
            return AdminResult<User>.Failure(EmailTaken);

        // The last point where the caller can still call the change off.
        cancellationToken.ThrowIfCancellationRequested();

        // The members that change, by name: the audit event lists them, never a personal value.
        List<string> fields = [];
        var before = Snapshot.Of(user);
        IdentityResult result;
        if (emailChanged)
        {
            // One save: the address, unverified, the user name and a new security stamp, checked by Identity's validators.
            fields = ["email", .. Apply(user, changes)];
            user.UserName = email;
            result = await userManager.SetEmailAsync(user, email);
        }
        else
        {
            // On the user as read again while holding their row: a wrong password counted, or another change saved, since the caller
            // read them neither refuses this one, such as a second factor now required, nor is undone by it.
            result = await locks.RunLockedAsync(user, async () =>
            {
                before = Snapshot.Of(user);
                fields = [];
                // Erased, or at another address, since then: these aren't changes to the user that the caller saw. Identity's own
                // validators would refuse an erased user too, who has no user name.
                if (user.DeletedAt is not null || (email is not null && ChangesEmail(user, email)))
                    return IdentityResult.Failed();

                fields = Apply(user, changes);
                return fields.Count == 0 ? IdentityResult.Success : await userManager.UpdateAsync(user);
            }, CancellationToken.None);
            if (result.Succeeded && fields.Count == 0)
                return AdminResult<User>.Success(user);
        }

        if (!result.Succeeded)
        {
            // The user stays tracked: put it back, so no later save in this scope writes the refused values.
            before.Restore(user);
            return result.Errors.Any(error => error.Code is "DuplicateEmail" or "DuplicateUserName")
                ? AdminResult<User>.Failure(EmailTaken)
                : AdminResult<User>.Failure(Invalid, "The user couldn't be updated. Try again.");
        }

        var data = new Dictionary<string, string> { ["fields"] = string.Join(' ', fields) };
        // Not personal, and an auditor must see when a protection was lifted (ADR-0028).
        if (fields.Contains(MfaRequiredField))
            data[MfaRequiredField] = user.MfaRequired ? "true" : "false";
        if (emailChanged)
        {
            // The change is saved: from here on nothing is cancellable, so a caller that drops the connection can't stop the sessions
            // ending, the notice or the event. The stamp rotated with the address; this ends the sessions and revokes the grants and
            // tokens issued under the old one.
            try
            {
                await sessions.EndAllAsync(user, SessionEndCauses.EmailChanged, CancellationToken.None);
            }
            finally
            {
                // Even when ending the sessions fails (a database fault): the address changed, and the stamp with it, so the old
                // address hears of it. The failure then reaches the caller without the event, since the context may still hold
                // the failed write. Never throws.
                data["notice"] = await AccountNotice.SendAsync(
                    emailSender, emailComposer, logger, EmailMessages.EmailChanged, user, before.Email, before.EmailConfirmed, timeProvider.GetUtcNow());
            }
        }

        await audit.RecordAsync(new AuditRecord(AuditActions.UserUpdated, AuditSubject.User(user.Id), Data: data));
        return AdminResult<User>.Success(user);
    }

    // Sets what the changes give, but the address, and says which members that changed, by the names audit events use.
    private static List<string> Apply(User user, UserChanges changes)
    {
        var fields = new List<string>();
        if (changes.FirstName?.Trim() is { } firstName && firstName != user.FirstName)
        {
            user.FirstName = firstName;
            fields.Add("first_name");
        }

        if (changes.LastName?.Trim() is { } lastName && lastName != user.LastName)
        {
            user.LastName = lastName;
            fields.Add("last_name");
        }

        // An empty language clears it: the tenant's default.
        var language = changes.Language is null ? user.Language : string.IsNullOrWhiteSpace(changes.Language) ? null : changes.Language.Trim();
        if (language != user.Language)
        {
            user.Language = language;
            fields.Add("language");
        }

        if (changes.MfaRequired is { } mfaRequired && mfaRequired != user.MfaRequired)
        {
            user.MfaRequired = mfaRequired;
            fields.Add(MfaRequiredField);
        }

        return fields;
    }

    /// <summary>
    /// Erases a user (ADR-0007): ends their sessions, deletes their grants, tokens, links, claims and logins, and wipes their row, which
    /// stays to hold their id so it never becomes anyone else's <c>sub</c>. Each step can run again: a failure leaves the user in place
    /// until the row is wiped, and a retry finishes the job. False when the user was already erased by another request.
    /// </summary>
    public async Task<bool> EraseAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);

        // Stamp, sessions, and revocation first: whatever happens next, nothing the user holds works any more.
        await sessions.EndAllAsync(user, SessionEndCauses.Deleted, cancellationToken);

        var subject = user.Id.ToString();
        await DeleteGrantsAndTokensAsync(subject, cancellationToken);

        if (!await erasure.EraseAsync(user.Id, timeProvider.GetUtcNow(), cancellationToken))
            return false;

        // A password sign-in that landed before the wipe may have left a grant. Nobody can sign in as the user now: this sweep is the
        // last. Not cancellable, as the row is already wiped and a retry would find no user.
        await DeleteGrantsAndTokensAsync(subject, CancellationToken.None);

        await audit.RecordAsync(new AuditRecord(AuditActions.UserDeleted, AuditSubject.User(user.Id)));
        return true;
    }

    // Every grant, the user's recorded consent included; deleting one deletes its tokens. Then any token without a grant.
    private async Task DeleteGrantsAndTokensAsync(string subject, CancellationToken cancellationToken)
    {
        foreach (var authorization in await authorizations.FindBySubjectAsync(subject, cancellationToken).ToListAsync(cancellationToken))
            await authorizations.DeleteAsync(authorization, cancellationToken);
        foreach (var token in await tokens.FindBySubjectAsync(subject, cancellationToken).ToListAsync(cancellationToken))
            await tokens.DeleteAsync(token, cancellationToken);
    }

    /// <summary>
    /// Refuses the user at sign-in from now on, ends their sessions, revokes their tokens, and voids their pending links (their security
    /// stamp changes). Disabling a disabled user ends whatever they still have. A user whom their directory had disabled counts as
    /// disabled by the caller from then on: the directory no longer enables them (ADR-0032).
    /// </summary>
    public Task DisableAsync(User user, CancellationToken cancellationToken = default) =>
        DisableAsync(user, byDirectory: false, cancellationToken);

    /// <summary>
    /// The same for the user's directory (ADR-0032). It may enable them again, unless someone else had disabled them before.
    /// </summary>
    internal Task DisableFromDirectoryAsync(User user, CancellationToken cancellationToken) =>
        DisableAsync(user, byDirectory: true, cancellationToken);

    private async Task DisableAsync(User user, bool byDirectory, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);

        // Saves DisabledAt with the new stamp and who disabled them, deletes the sessions and revokes the tokens.
        var changed = false;
        await sessions.EndAllAsync(user, SessionEndCauses.Disabled, async current =>
        {
            changed = current.DisabledAt is null;
            current.DisabledAt ??= timeProvider.GetUtcNow();
            if (!byDirectory)
                changed |= await directories.SetDisabledByDirectoryAsync(current.Id, false, CancellationToken.None);
            else if (changed)
                await directories.SetDisabledByDirectoryAsync(current.Id, true, CancellationToken.None);
        }, cancellationToken);
        if (changed)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserDisabled, AuditSubject.User(user.Id)));
    }

    /// <summary>Lets the user sign in again. What disabling ended stays ended: their old links don't come back.</summary>
    public Task<AdminResult> EnableAsync(User user) => EnableAsync(user, byDirectory: false);

    /// <summary>
    /// The same for the user's directory (ADR-0032), when it's the one that disabled them. A user whom an administrator or a back end
    /// disabled stays so, which isn't a failure: <see cref="User.DisabledAt"/> tells.
    /// </summary>
    internal Task<AdminResult> EnableFromDirectoryAsync(User user) => EnableAsync(user, byDirectory: true);

    private async Task<AdminResult> EnableAsync(User user, bool byDirectory)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.DisabledAt is null)
            return AdminResult.Success();

        // Holding the user's row: an administrator who disables them at this moment comes before, and is seen, or after, and wins.
        var enabled = false;
        var result = await locks.RunLockedAsync(user, async () =>
        {
            enabled = false;
            if (user.DeletedAt is not null)
                return IdentityResult.Failed();
            if (user.DisabledAt is not { } disabledAt)
                return IdentityResult.Success;
            if (byDirectory && await directories.FindAsync(user.Id) is not { DisabledByDirectory: true })
                return IdentityResult.Success;

            user.DisabledAt = null;
            var saved = await userManager.UpdateAsync(user);
            if (!saved.Succeeded)
            {
                // The user stays tracked: put it back, so no later save in this scope enables them.
                user.DisabledAt = disabledAt;
                return saved;
            }

            await directories.SetDisabledByDirectoryAsync(user.Id, false);
            enabled = true;
            return saved;
        }, CancellationToken.None);
        if (!result.Succeeded)
            return AdminResult.Failure(Invalid, "The user couldn't be updated. Try again.");

        if (enabled)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserEnabled, AuditSubject.User(user.Id)));
        return AdminResult.Success();
    }

    internal static List<string> Validate(string email, string? firstName, string? lastName, string? language, Guid? id)
    {
        var errors = new List<string>();

        if (string.IsNullOrEmpty(email))
            errors.Add("An email address is required.");
        else if (!IsEmailAddress(email))
            errors.Add("The email address is not valid.");

        if (firstName?.Trim().Length > MaxNameLength || lastName?.Trim().Length > MaxNameLength)
            errors.Add($"Names are at most {MaxNameLength} characters long.");

        if (!string.IsNullOrWhiteSpace(language) && !IsLanguageTag(language.Trim()))
            errors.Add("The language must be a language tag such as 'fr', 'ht' or 'en-US'.");

        if (id == Guid.Empty)
            errors.Add("A given id can't be empty.");

        return errors;
    }

    /// <summary>Identity's own check, made before anything is stored.</summary>
    internal static bool IsEmailAddress(string email) => new EmailAddressAttribute().IsValid(email);

    /// <summary>Whether <paramref name="language"/> has the shape of a language tag, such as <c>fr</c> or <c>en-US</c>.</summary>
    public static bool IsLanguageTag(string language) => language.Length <= MaxLanguageLength && LanguageTag().IsMatch(language);

    private IEnumerable<string> UserNameErrors(string email) => UserNameErrors(userManager, email);

    // The email is the user name too: Identity allows only some characters in user names.
    internal static IEnumerable<string> UserNameErrors(UserManager<User> userManager, string email)
    {
        var allowed = userManager.Options.User.AllowedUserNameCharacters;
        if (!string.IsNullOrEmpty(allowed) && email.Any(character => !allowed.Contains(character)))
            yield return "The email address has characters that aren't allowed.";
    }

    private sealed record Snapshot(
        string? Email,
        string? NormalizedEmail,
        bool EmailConfirmed,
        string? UserName,
        string? NormalizedUserName,
        string? SecurityStamp,
        string? ConcurrencyStamp,
        string FirstName,
        string LastName,
        string? Language,
        bool MfaRequired)
    {
        public static Snapshot Of(User user) => new(
            user.Email,
            user.NormalizedEmail,
            user.EmailConfirmed,
            user.UserName,
            user.NormalizedUserName,
            user.SecurityStamp,
            user.ConcurrencyStamp,
            user.FirstName,
            user.LastName,
            user.Language,
            user.MfaRequired);

        public void Restore(User user)
        {
            user.Email = Email;
            user.NormalizedEmail = NormalizedEmail;
            user.EmailConfirmed = EmailConfirmed;
            user.UserName = UserName;
            user.NormalizedUserName = NormalizedUserName;
            user.SecurityStamp = SecurityStamp;
            user.ConcurrencyStamp = ConcurrencyStamp;
            user.FirstName = FirstName;
            user.LastName = LastName;
            user.Language = Language;
            user.MfaRequired = MfaRequired;
        }
    }

    // A BCP 47 tag's shape: a primary language, then subtags. Which languages are offered is the tenant's setting (step 4).
    [GeneratedRegex("^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$")]
    private static partial Regex LanguageTag();
}
