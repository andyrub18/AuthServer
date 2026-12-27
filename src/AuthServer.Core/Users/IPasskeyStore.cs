namespace AuthServer.Core.Users;

/// <summary>A passkey as its user's account page shows it.</summary>
public sealed record PasskeySummary(Guid Id, string Name, DateTimeOffset CreatedAt, DateTimeOffset? LastUsedAt);

/// <summary>
/// The current tenant's passkeys (ADR-0026), beyond what Identity's user store does with them: it finds, adds and removes one through
/// <see cref="Microsoft.AspNetCore.Identity.UserManager{TUser}"/>. Calls join the transaction of <see cref="IUserLockStore"/>.
/// </summary>
public interface IPasskeyStore
{
    /// <summary>The user's passkeys, the oldest first.</summary>
    Task<IReadOnlyList<PasskeySummary>> ListAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>How many passkeys each of the users has; those who have none may be missing.</summary>
    Task<IReadOnlyDictionary<Guid, int>> CountAsync(IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken = default);

    /// <summary>One of the user's passkeys, as stored; null when they have no such passkey.</summary>
    Task<Passkey?> FindAsync(Guid userId, Guid passkeyId, CancellationToken cancellationToken = default);

    /// <summary>The id of the user's passkey with this credential id; null when they have no such passkey.</summary>
    Task<Guid?> FindIdAsync(Guid userId, byte[] credentialId, CancellationToken cancellationToken = default);

    /// <summary>
    /// Saves a passkey's use, unless it was used at or after <paramref name="challengeMadeAt"/>, or is gone: then false, and nothing
    /// changes.
    /// </summary>
    Task<bool> TryUseAsync(
        Guid passkeyId, DateTimeOffset challengeMadeAt, DateTimeOffset usedAt, long signCount, bool backedUp,
        CancellationToken cancellationToken = default);

    /// <summary>Deletes all of the user's passkeys, and gives their ids.</summary>
    Task<IReadOnlyList<Guid>> RemoveAllAsync(Guid userId, CancellationToken cancellationToken = default);
}
