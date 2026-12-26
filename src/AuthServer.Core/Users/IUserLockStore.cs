namespace AuthServer.Core.Users;

/// <summary>
/// One user's sign-in attempts and second-factor changes, one request at a time (ADR-0021, ADR-0022). A check reads the user's
/// counts, decides, then saves them. Checks sent at once would all read the same counts, and all but one save would fail on the
/// user's concurrency stamp, so their wrong passwords and codes would go uncounted: lockout would not hold.
/// </summary>
public interface IUserLockStore
{
    /// <summary>
    /// Runs <paramref name="work"/> in one transaction that holds the user's row, so another call for the same user waits until this
    /// one ends. Once the row is held, the user and their tokens are read again, so <paramref name="work"/> sees what the call before
    /// it saved. Its saves go into the transaction, which commits when it returns. It may run more than once, when the database
    /// refuses the transaction for a conflict: it does nothing outside the database.
    /// <para>
    /// What the caller checked before the row was held may no longer hold, and <paramref name="user"/> now carries the new values.
    /// So work that a cookie allows keeps the security stamp the cookie matched, and compares it again in <paramref name="work"/>.
    /// A change to the user that the caller hasn't saved is lost.
    /// </para>
    /// </summary>
    Task<T> RunLockedAsync<T>(User user, Func<Task<T>> work, CancellationToken cancellationToken = default);
}
