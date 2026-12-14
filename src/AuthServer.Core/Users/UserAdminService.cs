using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Core.Users;

/// <param name="Id">A given id, for imports and seeding: it becomes the user's <c>sub</c>. Null: a new one.</param>
/// <param name="Language">A BCP 47 tag; null for the tenant's default.</param>
public sealed record NewUser(
    string Email, string? FirstName, string? LastName, string? Language = null, Guid? Id = null, bool IsAdministrator = false);

/// <summary>
/// What administrators and the admin API do to a tenant's users (ADR-0004): create them, without a password, disable and enable them.
/// Every operation acts in the current tenant only.
/// </summary>
public sealed partial class UserAdminService(
    UserManager<User> userManager, SessionService sessions, AuditService audit, TimeProvider timeProvider)
{
    public const int MaxNameLength = 100;
    public const int MaxLanguageLength = 35;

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

        // The email is the user name too: Identity allows only some characters in user names.
        var allowed = userManager.Options.User.AllowedUserNameCharacters;
        if (!string.IsNullOrEmpty(allowed) && email.Any(character => !allowed.Contains(character)))
            errors.Add("The email address has characters that aren't allowed.");

        return errors;
    }

    /// <summary>Creates a user with no password: they set one through an invitation.</summary>
    public async Task<AdminResult<User>> CreateAsync(NewUser input, CancellationToken cancellationToken = default)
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
            CreatedAt = timeProvider.GetUtcNow(),
        };
        if (input.Id is { } givenId)
            user.Id = givenId;

        var result = await userManager.CreateAsync(user);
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

        return result.Errors.Any(error => error.Code is "DuplicateEmail" or "DuplicateUserName")
            ? AdminResult<User>.Failure(EmailTaken)
            : AdminResult<User>.Failure(Invalid, "The email address is not valid.");
    }

    public Task<User?> FindAsync(Guid id) => userManager.FindByIdAsync(id.ToString());

    public Task<User?> FindByEmailAsync(string email) => userManager.FindByEmailAsync(email.Trim());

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

        if (firstName?.Trim().Length > MaxNameLength || lastName?.Trim().Length > MaxNameLength)
            errors.Add($"Names are at most {MaxNameLength} characters long.");

        if (!string.IsNullOrWhiteSpace(language) && (language.Trim().Length > MaxLanguageLength || !LanguageTag().IsMatch(language.Trim())))
            errors.Add("The language must be a language tag such as 'fr', 'ht' or 'en-US'.");

        if (id == Guid.Empty)
            errors.Add("A given id can't be empty.");

        return errors;
    }

    // A BCP 47 tag's shape: a primary language, then subtags. Which languages are offered is the tenant's setting (step 4).
    [GeneratedRegex("^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$")]
    private static partial Regex LanguageTag();
}
