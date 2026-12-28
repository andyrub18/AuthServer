using AuthServer.Core.Users;

namespace AuthServer.Core.Directories;

/// <summary>What a store looks for, with names and addresses already normalized. A null member doesn't filter.</summary>
public sealed record DirectoryQuery(Guid? UserId, (Guid ClientId, string Value)? ExternalId, string? NormalizedEmail, int Skip, int Take)
{
    // Personal data: a record would print it all.
    public override string ToString() => nameof(DirectoryQuery);
}

/// <summary>
/// The current tenant's links between users and the directories that provision them (ADR-0032). Its writes join the transaction of
/// <see cref="IUserLockStore"/>, when one is open.
/// </summary>
public interface IDirectoryStore
{
    Task<DirectoryLink?> FindAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>
    /// The user a directory knows by this name: the one whose link has it, else the one with this email address whom no directory has
    /// changed yet.
    /// </summary>
    Task<Guid?> FindUserIdAsync(string normalizedUserName, CancellationToken cancellationToken = default);

    /// <summary>A page of the tenant's users, oldest first, with their links.</summary>
    Task<DirectoryPage> SearchAsync(DirectoryQuery query, CancellationToken cancellationToken = default);

    /// <summary>
    /// Has the next save in this scope store <paramref name="link"/>, so that a new user and their link are stored together or not at
    /// all. A name that is taken fails that save as <see cref="DirectoryService.DuplicateUserNameErrorCode"/>. Call <see cref="Forget"/>
    /// afterwards.
    /// </summary>
    void AddWithNextSave(DirectoryLink link);

    /// <summary>Drops what <see cref="AddWithNextSave"/> left, saved or not: no later save in this scope writes it.</summary>
    void Forget(DirectoryLink link);

    /// <summary>Stores a new link or a changed one. False when another user has its name in the tenant: nothing is stored then.</summary>
    Task<bool> SaveAsync(DirectoryLink link, bool isNew, CancellationToken cancellationToken = default);

    /// <summary>Records whether the directory is who disabled the user. True when that changed; false too for a user without a link.</summary>
    Task<bool> SetDisabledByDirectoryAsync(Guid userId, bool byDirectory, CancellationToken cancellationToken = default);
}
