namespace AuthServer.Core.Users;

/// <summary>
/// Erases what Identity's own API can't: a user's personal data, keeping the row that holds their id (ADR-0007). Acts in the current
/// tenant only.
/// </summary>
public interface IUserErasureStore
{
    /// <summary>
    /// In one transaction: deletes the user's claims, external logins, Identity tokens, emailed links and sessions, and wipes their row (email
    /// address, user name, names, phone number, password, language, lockout and two-factor state, with new stamps), setting
    /// <see cref="User.DeletedAt"/> to <paramref name="erasedAt"/>. False when the tenant has no such user, or they were already erased.
    /// </summary>
    Task<bool> EraseAsync(Guid userId, DateTimeOffset erasedAt, CancellationToken cancellationToken = default);

    /// <summary>
    /// Whether the current tenant has an erased user with this id. The tenant's queries no longer see them, but their row keeps the id:
    /// ids are never reused (ADR-0007).
    /// </summary>
    Task<bool> IsErasedAsync(Guid userId, CancellationToken cancellationToken = default);
}
