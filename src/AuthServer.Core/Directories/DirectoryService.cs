using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;

namespace AuthServer.Core.Directories;

/// <summary>
/// What a tenant's directory does to the tenant's users through SCIM (ADR-0032). It reads them all. It changes those it created, or
/// was the first to change: another directory's are refused, and AuthServer's administrators always. Every operation acts in the
/// current tenant only.
/// </summary>
/// <remarks>Messages name SCIM's attributes, since the directory's administrator reads them, and never a value.</remarks>
public sealed class DirectoryService(
    UserManager<User> userManager,
    UserAdminService users,
    IDirectoryStore directories,
    IUserLockStore locks,
    IOpenIddictApplicationManager applications,
    AuditService audit,
    TimeProvider timeProvider)
{
    public const int MaxUserNameLength = 256;
    public const int MaxExternalIdLength = 256;
    public const int MaxPageSize = 200;

    /// <summary>The user store's error code when a new user's <c>userName</c> was taken by another request in between.</summary>
    public const string DuplicateUserNameErrorCode = "DuplicateDirectoryUserName";

    public static readonly AdminError UserNameTaken = new("directory.user_name_taken", "A user with this userName already exists.");
    public static readonly AdminError EmailTaken = new(UserAdminService.EmailTaken.Code, "A user with this email address already exists.");
    public static readonly AdminError Invalid = new(UserAdminService.Invalid.Code, "The user is not valid.");
    public static readonly AdminError NotFound = new("user.not_found", "No user has this id in this tenant.");

    /// <summary>Two directories that disagree on who has left would defeat the purpose of both.</summary>
    public static readonly AdminError OtherDirectory = new("directory.other_client", "Another client manages this user.");

    /// <summary>A directory changes no administrator: a leaked secret could otherwise lock them all out.</summary>
    public static readonly AdminError Protected = new(
        UserAdminService.Protected.Code, "This user administers AuthServer: manage them in its console.");

    /// <summary>Another request changed the user between the checks and the save.</summary>
    public static readonly AdminError Conflict = new("directory.conflict", "The user was changed at the same time. Try again.");

    /// <summary>The id under which links keep a service client, from the client id in its token. Null when the tenant has no such client.</summary>
    public async Task<Guid?> FindClientAsync(string clientId, CancellationToken cancellationToken = default) =>
        await applications.FindByClientIdAsync(clientId, cancellationToken) is { } application
        && Guid.TryParse(await applications.GetIdAsync(application, cancellationToken), out var id)
            ? id
            : null;

    public async Task<DirectoryUser?> FindAsync(Guid id, CancellationToken cancellationToken = default) =>
        await userManager.FindByIdAsync(id.ToString()) is { } user ? await FindAsync(user, cancellationToken) : null;

    /// <summary>A user already read, with their link: which client manages them, and whether it disabled them.</summary>
    public async Task<DirectoryUser> FindAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return new DirectoryUser(user, await directories.FindAsync(user.Id, cancellationToken));
    }

    /// <summary>
    /// The tenant's users that match, oldest first, administrators included. An external id matches only the users that
    /// <paramref name="clientId"/> gave it to.
    /// </summary>
    public async Task<DirectoryPage> SearchAsync(Guid clientId, DirectorySearch search, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(search);
        ArgumentOutOfRangeException.ThrowIfNegative(search.Skip);
        ArgumentOutOfRangeException.ThrowIfNegative(search.Take);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(search.Take, MaxPageSize);

        // What can't be anyone's matches no one, without asking the database.
        if (!CanMatch(search.UserName) || !CanMatch(search.ExternalId) || !CanMatch(search.Email))
            return new DirectoryPage([], 0);

        var userId = search.Id;
        if (search.UserName is not null)
        {
            var named = await directories.FindUserIdAsync(Normalize(search.UserName), cancellationToken);
            if (named is null || (userId is not null && userId != named))
                return new DirectoryPage([], 0);
            userId = named;
        }

        return await directories.SearchAsync(
            new DirectoryQuery(
                userId,
                search.ExternalId is null ? null : (clientId, search.ExternalId),
                search.Email is null ? null : userManager.NormalizeEmail(search.Email.Trim()),
                search.Skip,
                search.Take),
            cancellationToken);
    }

    /// <summary>
    /// Creates a user whom <paramref name="clientId"/> manages. They get no password and no email, and their address counts as unproven: they
    /// come in through the tenant's provider, or an invitation.
    /// </summary>
    public async Task<AdminResult<DirectoryUser>> CreateAsync(Guid clientId, NewDirectoryUser input, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);

        var errors = Check(new DirectoryChanges(
            input.UserName, input.Email, input.ExternalId, input.FirstName, input.LastName, input.Language));
        if (errors.Count > 0)
            return AdminResult<DirectoryUser>.Failure(Invalid, errors);

        var normalizedUserName = Normalize(input.UserName);
        if (await directories.FindUserIdAsync(normalizedUserName, cancellationToken) is not null)
            return AdminResult<DirectoryUser>.Failure(UserNameTaken);

        var now = timeProvider.GetUtcNow();
        var link = new DirectoryLink
        {
            ClientId = clientId,
            UserName = input.UserName,
            NormalizedUserName = normalizedUserName,
            ExternalId = string.IsNullOrEmpty(input.ExternalId) ? null : input.ExternalId,
            CreatedAt = now,
            UpdatedAt = now,
        };
        var created = await users.CreateFromDirectoryAsync(
            new NewUser(input.Email, input.FirstName, input.LastName, input.Language), link, input.Active, cancellationToken);
        return created.Succeeded
            ? AdminResult<DirectoryUser>.Success(new DirectoryUser(created.Value!, link))
            : Failure(created.Code, created.Errors);
    }

    /// <summary>
    /// Changes a user, whom <paramref name="clientId"/> manages from then on when no one did. Everything is checked before anything is saved.
    /// Making them active enables only a user whom the directory disabled: the answer's user tells.
    /// </summary>
    public async Task<AdminResult<DirectoryUser>> ChangeAsync(
        Guid clientId, DirectoryUser target, DirectoryChanges changes, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(changes);

        var user = target.User;
        if (Refusal(clientId, target) is { } refusal)
            return AdminResult<DirectoryUser>.Failure(refusal);

        var errors = Check(changes);
        if (errors.Count > 0)
            return AdminResult<DirectoryUser>.Failure(Invalid, errors);

        if (changes.Email is not null && users.ChangesEmail(user, changes.Email)
            && await users.FindByEmailAsync(changes.Email) is { } other && other.Id != user.Id)
            return AdminResult<DirectoryUser>.Failure(EmailTaken);
        if (await directories.FindUserIdAsync(Normalize(changes.UserName ?? target.UserName), cancellationToken) is { } named && named != user.Id)
            return AdminResult<DirectoryUser>.Failure(UserNameTaken);

        // The last point where the caller can still call the change off: a directory that hangs up must not leave it half done.
        cancellationToken.ThrowIfCancellationRequested();

        // The link first: it says who disabled the user. Then the end of their access, before what another request could still refuse,
        // an address taken since the check. Each step can run again, and the directory sends a refused change again.
        var (failure, link) = await LinkAsync(clientId, user, changes);
        if (failure is not null)
            return AdminResult<DirectoryUser>.Failure(failure);

        if (changes.Active is false)
            await users.DisableFromDirectoryAsync(user, CancellationToken.None);

        var updated = await users.UpdateAsync(
            user, new UserChanges(changes.Email, changes.FirstName, changes.LastName, changes.Language), CancellationToken.None);
        if (!updated.Succeeded)
            return updated.Code == UserAdminService.Invalid.Code ? AdminResult<DirectoryUser>.Failure(Conflict) : Failure(updated.Code, updated.Errors);

        if (changes.Active is true && !(await users.EnableFromDirectoryAsync(user)).Succeeded)
            return AdminResult<DirectoryUser>.Failure(Conflict);

        return AdminResult<DirectoryUser>.Success(new DirectoryUser(user, link));
    }

    /// <summary>Erases a user (ADR-0007): their id stays taken, their address and <c>userName</c> are free again.</summary>
    public async Task<AdminResult> EraseAsync(Guid clientId, DirectoryUser target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);

        if (Refusal(clientId, target) is { } refusal)
            return AdminResult.Failure(refusal);

        // The caller's first, while holding the user's row: a directory that took them over since they were read keeps them, and one that
        // comes after this finds them taken. An erasure can't be undone.
        var (failure, _) = await LinkAsync(clientId, target.User, new DirectoryChanges());
        if (failure is not null)
            return AdminResult.Failure(failure);
        return await users.EraseAsync(target.User, cancellationToken) ? AdminResult.Success() : AdminResult.Failure(NotFound);
    }

    private static AdminError? Refusal(Guid clientId, DirectoryUser target) =>
        target.User.IsAdministrator ? Protected
        : target.Link?.ClientId is { } manager && manager != clientId ? OtherDirectory
        : null;

    // Makes the user the directory's, and keeps what it calls them. Holding their row: two changes at once follow each other, a second
    // directory finds the first one's link, and an erased user gets none.
    private async Task<(AdminError? Failure, DirectoryLink? Link)> LinkAsync(Guid clientId, User user, DirectoryChanges changes)
    {
        List<string> fields = [];
        var outcome = await locks.RunLockedAsync(user, async () =>
        {
            fields = [];
            if (user.DeletedAt is not null)
                return (NotFound, null);

            var stored = await directories.FindAsync(user.Id);
            if (Refusal(clientId, new DirectoryUser(user, stored)) is { } refusal)
                return (refusal, null);

            var link = stored ?? new DirectoryLink { UserId = user.Id, CreatedAt = timeProvider.GetUtcNow() };
            var before = new DirectoryUser(user, stored);
            var (userName, externalId) = (before.UserName, before.ExternalIdFor(clientId));

            link.UserName = changes.UserName ?? userName;
            link.NormalizedUserName = Normalize(link.UserName);
            // What a deleted client called them isn't the next one's.
            link.ExternalId = changes.ExternalId is null ? externalId : changes.ExternalId.Length == 0 ? null : changes.ExternalId;

            if (link.UserName != userName)
                fields.Add("user_name");
            if (link.ExternalId != externalId)
                fields.Add("external_id");
            if (stored?.ClientId != clientId)
                fields.Add("directory");
            link.ClientId = clientId;
            if (fields.Count == 0)
                return (null, link);

            link.UpdatedAt = timeProvider.GetUtcNow();
            return await directories.SaveAsync(link, isNew: stored is null) ? ((AdminError?)null, link) : (UserNameTaken, null);
        }, CancellationToken.None);

        if (outcome.Item1 is null && fields.Count > 0)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserUpdated, AuditSubject.User(user.Id),
                Data: new Dictionary<string, string> { ["fields"] = string.Join(' ', fields) }));
        return outcome;
    }

    private static AdminResult<DirectoryUser> Failure(string? code, IReadOnlyList<string> errors) =>
        code == EmailTaken.Code ? AdminResult<DirectoryUser>.Failure(EmailTaken)
        : code == UserNameTaken.Code ? AdminResult<DirectoryUser>.Failure(UserNameTaken)
        : new AdminResult<DirectoryUser>(null, errors) { Code = code };

    // What's wrong with what a directory sent, by SCIM's names, before anything is stored.
    private List<string> Check(DirectoryChanges changes)
    {
        var errors = new List<string>();

        if (changes.UserName is { } userName)
        {
            if (string.IsNullOrWhiteSpace(userName))
                errors.Add("userName: a value is required.");
            else if (!IsText(userName, MaxUserNameLength))
                errors.Add(NotText("userName", MaxUserNameLength));
        }

        if (!string.IsNullOrEmpty(changes.ExternalId) && !IsText(changes.ExternalId, MaxExternalIdLength))
            errors.Add(NotText("externalId", MaxExternalIdLength));

        if (changes.Email is { } email && !IsEmailAddress(email))
            errors.Add("emails: the address is not one that AuthServer accepts.");

        if (changes.FirstName is { } firstName && !IsText(firstName.Trim(), UserAdminService.MaxNameLength))
            errors.Add(NotText("name.givenName", UserAdminService.MaxNameLength));
        if (changes.LastName is { } lastName && !IsText(lastName.Trim(), UserAdminService.MaxNameLength))
            errors.Add(NotText("name.familyName", UserAdminService.MaxNameLength));

        if (!string.IsNullOrWhiteSpace(changes.Language) && !UserAdminService.IsLanguageTag(changes.Language.Trim()))
            errors.Add("preferredLanguage: a language tag is needed, such as 'fr' or 'en-US'.");

        return errors;
    }

    /// <summary>Whether a user can have this email address: what a <c>userName</c> must be to serve as one.</summary>
    public bool IsEmailAddress(string email)
    {
        ArgumentNullException.ThrowIfNull(email);
        var address = email.Trim();
        return IsText(address, ActionTokenService.MaxEmailLength)
            && UserAdminService.IsEmailAddress(address)
            && !UserAdminService.UserNameErrors(userManager, address).Any();
    }

    private string Normalize(string userName) => userManager.NormalizeName(userName);

    private static bool CanMatch(string? value) => value is null || (value.Length > 0 && IsText(value, MaxUserNameLength));

    // PostgreSQL keeps no NUL, and no other control character belongs in a name or an id.
    private static bool IsText(string value, int maxLength) => value.Length <= maxLength && !value.Any(char.IsControl);

    private static string NotText(string attribute, int maxLength) =>
        $"{attribute}: at most {maxLength} characters, without control characters.";
}
