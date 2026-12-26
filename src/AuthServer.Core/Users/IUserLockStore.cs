namespace AuthServer.Core.Users;

/// <summary>
/// One user's second-factor work, one request at a time (ADR-0021). A code check reads the user's counts, checks the code, then
/// saves the counts. Checks sent at once would all read the same counts, and all but one save would fail on the user's
/// concurrency stamp, so their wrong codes would go uncounted: lockout and the ceiling of wrong codes would not hold.
/// </summary>
public interface IUserLockStore
{
    /// <summary>
    /// Runs <paramref name="work"/> in one transaction that holds the user's row, so another call for the same user waits until this
    /// one ends. Once the row is held, the user and their tokens are read again, so <paramref name="work"/> sees what the call before
    /// it saved. Its saves go into the transaction, which commits when it returns. It may run more than once, when the database
    /// refuses the transaction for a conflict: it does nothing outside the database.
    /// </summary>
    Task<T> RunLockedAsync<T>(User user, Func<Task<T>> work, CancellationToken cancellationToken = default);
}
