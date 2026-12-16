using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;

namespace AuthServer.Core.Users;

/// <param name="Id">A given id, for imports and seeding: it becomes the user's <c>sub</c>. Null: a new one.</param>
/// <param name="Language">A BCP 47 tag; null for the tenant's default.</param>
public sealed record NewUser(
    string Email, string? FirstName, string? LastName, string? Language = null, Guid? Id = null, bool IsAdministrator = false);

/// <summary>
/// What to change on a user (ADR-0007). A null member stays as it is; an empty name or language clears it. The email address can't be
/// cleared.
/// </summary>
public sealed record UserChanges(string? Email = null, string? FirstName = null, string? LastName = null, string? Language = null);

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
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    IUserErasureStore erasure,
    AuditService audit,
    IEmailSender emailSender,
    ITenantContext tenantContext,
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
        CreateAsync(input, password: null, emailConfirmed: false, cancellationToken);

    /// <summary>
    /// Seeding (ADR-0009): creates a user with the password a seed file gives, under Identity's password rules, and with their address
    /// verified when the file says so, in one write. Only Core's seeding calls it: administrators never set a user's password.
    /// </summary>
    internal Task<AdminResult<User>> CreateWithPasswordAsync(
        NewUser input, string? password, bool emailConfirmed, CancellationToken cancellationToken = default) =>
        CreateAsync(input, password, emailConfirmed, cancellationToken);

    /// <summary>What Identity's password rules say of <paramref name="password"/> for a user with this address, as error codes.</summary>
    internal async Task<IReadOnlyList<string>> PasswordErrorsAsync(string email, string password)
    {
        var user = new User { UserName = email, Email = email };
        var codes = new List<string>();
        foreach (var validator in userManager.PasswordValidators)
            codes.AddRange((await validator.ValidateAsync(userManager, user, password)).Errors.Select(error => error.Code));
        return codes;
    }

    private async Task<AdminResult<User>> CreateAsync(NewUser input, string? password, bool emailConfirmed, CancellationToken cancellationToken)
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
            EmailConfirmed = emailConfirmed,
            CreatedAt = timeProvider.GetUtcNow(),
        };
        if (input.Id is { } givenId)
            user.Id = givenId;

        var result = password is null ? await userManager.CreateAsync(user) : await userManager.CreateAsync(user, password);
        if (result.Succeeded)
        {
            // Not whether they administer AuthServer: the admin API reads events, and never returns that flag (ADR-0004).
            await audit.RecordAsync(new AuditRecord(AuditActions.UserCreated, AuditSubject.User(user.Id)));
            return AdminResult<User>.Success(user);
        }

        // Codes, not Identity's descriptions: those can quote the email address. The store reports what the checks above couldn't
        // see: an id taken in another tenant, or a user created by another request in between.
        if (result.Errors.Any(error => error.Code == DuplicateIdErrorCode))
            return AdminResult<User>.Failure(IdTaken);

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
            UserStatus.Invited => users.Where(user => user.DisabledAt == null && user.PasswordHash == null),
            UserStatus.Active => users.Where(user => user.DisabledAt == null && user.PasswordHash != null),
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
    /// Changes a user's names, language or email address. A new address is unverified, and the user name follows it: the user signs in
    /// again only after verifying it, and their sessions, tokens and pending links end now (ADR-0007). A verified old address is told
    /// (ADR-0011). The same address in another case changes nothing.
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

        // The members that change, by name: the audit event lists them, never their values.
        var fields = new List<string>();
        var emailChanged = email is not null && ChangesEmail(user, email);
        if (emailChanged)
            fields.Add("email");

        var firstName = changes.FirstName?.Trim() ?? user.FirstName;
        if (firstName != user.FirstName)
            fields.Add("first_name");

        var lastName = changes.LastName?.Trim() ?? user.LastName;
        if (lastName != user.LastName)
            fields.Add("last_name");

        var language = changes.Language is null ? user.Language : string.IsNullOrWhiteSpace(changes.Language) ? null : changes.Language.Trim();
        if (language != user.Language)
            fields.Add("language");

        if (fields.Count == 0)
            return AdminResult<User>.Success(user);

        if (emailChanged && await userManager.FindByEmailAsync(email!) is { } other && other.Id != user.Id)
            return AdminResult<User>.Failure(EmailTaken);

        // The last point where the caller can still call the change off.
        cancellationToken.ThrowIfCancellationRequested();
        var before = Snapshot.Of(user);
        user.FirstName = firstName;
        user.LastName = lastName;
        user.Language = language;

        IdentityResult result;
        if (emailChanged)
        {
            // One save: the address, unverified, the user name and a new security stamp, checked by Identity's validators.
            user.UserName = email;
            result = await userManager.SetEmailAsync(user, email);
        }
        else
        {
            result = await userManager.UpdateAsync(user);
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
                // Even when ending the sessions fails (a concurrent write to the user, a database fault): the address changed, and
                // the stamp with it, so the old address hears of it. The failure then reaches the caller without the event, since
                // the context may still hold the failed write. Never throws.
                data["notice"] = await NotifyOldAddressAsync(user.Id, before.Email, before.EmailConfirmed);
            }
        }

        await audit.RecordAsync(new AuditRecord(AuditActions.UserUpdated, AuditSubject.User(user.Id), Data: data));
        return AdminResult<User>.Success(user);
    }

    // ADR-0011: someone else changed the address, so the old one hears of it, when it was verified: an unverified one may not be the
    // user's, and an email there would tell a stranger the account exists. Best effort: the change stands if the email can't go, and
    // the sender's own failures, a timeout included, only make the event say so.
    private async Task<string> NotifyOldAddressAsync(Guid userId, string? oldAddress, bool oldAddressVerified)
    {
        if (!oldAddressVerified || string.IsNullOrEmpty(oldAddress))
            return EmailChangedNotice.None;

        try
        {
            await emailSender.SendAsync(
                EmailChangedNotice.For(oldAddress, tenantContext.Current?.DisplayName, timeProvider.GetUtcNow()), CancellationToken.None);
            return EmailChangedNotice.Sent;
        }
        catch (Exception exception)
        {
            // The exception's type only: a mail server's answer often quotes the recipient's address.
            logger.LogWarning(
                "The notice that user {UserId}'s email address changed couldn't be sent ({Error}).", userId, exception.GetType().FullName);
            return EmailChangedNotice.Failed;
        }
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
    /// stamp changes). Disabling a disabled user ends whatever they still have.
    /// </summary>
    public async Task DisableAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        var wasDisabled = user.DisabledAt is not null;
        user.DisabledAt ??= timeProvider.GetUtcNow();

        // Saves DisabledAt with the new stamp, deletes the sessions and revokes the tokens.
        await sessions.EndAllAsync(user, SessionEndCauses.Disabled, cancellationToken);
        if (!wasDisabled)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserDisabled, AuditSubject.User(user.Id)));
    }

    /// <summary>Lets the user sign in again. What disabling ended stays ended: their old links don't come back.</summary>
    public async Task<AdminResult> EnableAsync(User user)
    {
        if (user.DisabledAt is null)
            return AdminResult.Success();

        user.DisabledAt = null;
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
            return AdminResult.Failure(Invalid, "The user couldn't be updated. Try again.");

        await audit.RecordAsync(new AuditRecord(AuditActions.UserEnabled, AuditSubject.User(user.Id)));
        return AdminResult.Success();
    }

    internal static List<string> Validate(string email, string? firstName, string? lastName, string? language, Guid? id)
    {
        var errors = new List<string>();

        if (string.IsNullOrEmpty(email))
            errors.Add("An email address is required.");
        else if (!new EmailAddressAttribute().IsValid(email))
            // Identity's own check, made before anything is stored.
            errors.Add("The email address is not valid.");

        if (firstName?.Trim().Length > MaxNameLength || lastName?.Trim().Length > MaxNameLength)
            errors.Add($"Names are at most {MaxNameLength} characters long.");

        if (!string.IsNullOrWhiteSpace(language) && (language.Trim().Length > MaxLanguageLength || !LanguageTag().IsMatch(language.Trim())))
            errors.Add("The language must be a language tag such as 'fr', 'ht' or 'en-US'.");

        if (id == Guid.Empty)
            errors.Add("A given id can't be empty.");

        return errors;
    }

    // The email is the user name too: Identity allows only some characters in user names.
    private IEnumerable<string> UserNameErrors(string email)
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
        string? Language)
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
            user.Language);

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
        }
    }

    // A BCP 47 tag's shape: a primary language, then subtags. Which languages are offered is the tenant's setting (step 4).
    [GeneratedRegex("^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$")]
    private static partial Regex LanguageTag();
}
