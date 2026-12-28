using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;

namespace AuthServer.Core.Directories;

/// <summary>
/// What a tenant's directory says of a user that it provisions with SCIM (ADR-0032), next to what AuthServer keeps of every user. A user
/// has one at most: from the first change a directory makes to them, or from their creation by it.
/// </summary>
public sealed class DirectoryLink : ITenantOwned
{
    public Guid UserId { get; set; }

    public Guid TenantId { get; set; }

    /// <summary>
    /// The service client that manages the user, by the id OpenIddict gives it. Null once that client is deleted: the user stays, and the
    /// next directory to change them takes them over.
    /// </summary>
    public Guid? ClientId { get; set; }

    /// <summary>The directory's <c>userName</c> for the user, as it sent it. Often an email address: never in a log, an event or a URL of ours.</summary>
    public string UserName { get; set; } = string.Empty;

    /// <summary><see cref="UserName"/> as Identity normalizes names: unique in the tenant whatever its case.</summary>
    public string NormalizedUserName { get; set; } = string.Empty;

    /// <summary>The directory's own id for the user, as it sent it. Shown to <see cref="ClientId"/> only.</summary>
    public string? ExternalId { get; set; }

    /// <summary>
    /// The directory disabled the user, so it may enable them again. False when an administrator or a product's back end did, whether
    /// before the directory or after it. Without meaning while the user isn't disabled.
    /// </summary>
    public bool DisabledByDirectory { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When a directory last changed this row, not the user.</summary>
    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>A user with their directory's link, when they have one.</summary>
public sealed record DirectoryUser(User User, DirectoryLink? Link)
{
    /// <summary>The user's name for a directory: the one it gave them, else their email address.</summary>
    public string UserName => Link?.UserName ?? User.Email ?? string.Empty;

    /// <summary>The directory's own id for the user, for the directory that sent it alone.</summary>
    public string? ExternalIdFor(Guid clientId) => Link is not null && Link.ClientId == clientId ? Link.ExternalId : null;
}

/// <summary>
/// A user that a directory creates. <paramref name="Email"/> is where AuthServer writes to them; <paramref name="UserName"/> is the
/// directory's own name for them, which may differ.
/// </summary>
public sealed record NewDirectoryUser(
    string UserName, string Email, string? ExternalId = null, string? FirstName = null, string? LastName = null, string? Language = null,
    bool Active = true)
{
    // Personal data: a record would print it all.
    public override string ToString() => nameof(NewDirectoryUser);
}

/// <summary>
/// What a directory changes on a user. A null member stays as it is; an empty external id, name or language clears it. The user name and
/// the email address can't be cleared.
/// </summary>
public sealed record DirectoryChanges(
    string? UserName = null, string? Email = null, string? ExternalId = null, string? FirstName = null, string? LastName = null,
    string? Language = null, bool? Active = null)
{
    // Personal data: a record would print it all.
    public override string ToString() => nameof(DirectoryChanges);
}

/// <summary>
/// Which users a directory asks for: those that match every member given. Users are counted from <paramref name="Skip"/>, oldest first.
/// </summary>
public sealed record DirectorySearch(
    Guid? Id = null, string? UserName = null, string? ExternalId = null, string? Email = null, int Skip = 0, int Take = DirectoryService.MaxPageSize)
{
    // Personal data: a record would print it all.
    public override string ToString() => nameof(DirectorySearch);
}

/// <param name="Total">How many users match, on every page.</param>
public sealed record DirectoryPage(IReadOnlyList<DirectoryUser> Items, int Total);
