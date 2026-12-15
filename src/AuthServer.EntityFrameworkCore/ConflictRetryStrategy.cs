using Microsoft.EntityFrameworkCore.Storage;
using Npgsql;
using Npgsql.EntityFrameworkCore.PostgreSQL;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Tries a database operation again when PostgreSQL refused it for a conflict with another transaction: a serialization failure
/// (40001) or a deadlock (40P01). OpenIddict deletes a client or an authorization with its tokens in a serializable transaction, and
/// PostgreSQL refuses one of two that overlap, asking for it to be tried again. Only these two: both mean the transaction didn't
/// commit, so trying again never repeats work that was done, and a timeout or a lost connection still fails at once instead of
/// loading a struggling database again.
/// </summary>
/// <remarks>
/// A retrying strategy refuses a transaction begun outside it, and an ambient one (<c>TransactionScope</c>): a transaction of
/// AuthServer's own runs inside <c>Database.CreateExecutionStrategy().ExecuteAsync</c>, as OpenIddict's do.
/// </remarks>
internal sealed class ConflictRetryStrategy(ExecutionStrategyDependencies dependencies)
    : NpgsqlRetryingExecutionStrategy(dependencies, MaxRetries, MaxDelay, errorCodesToAdd: null)
{
    /// <summary>Attempts after the first. A conflict fails fast, so trying again costs little: at most 2.24 s of waiting in all.</summary>
    public const int MaxRetries = 6;

    public static readonly TimeSpan MaxDelay = TimeSpan.FromSeconds(1);

    private static readonly TimeSpan FirstDelay = TimeSpan.FromMilliseconds(40);

    // EF Core passes what a save threw unwrapped from its DbUpdateException.
    protected override bool ShouldRetryOn(Exception? exception) => exception is not null && IsConflict(exception);

    // Full jitter: transactions refused together would otherwise all try again together, and conflict again.
    protected override TimeSpan? GetNextDelay(Exception lastException) =>
        DelayBefore(ExceptionsEncountered.Count, Random.Shared.NextDouble());

    internal static bool IsConflict(Exception exception) =>
        exception is PostgresException { SqlState: PostgresErrorCodes.SerializationFailure or PostgresErrorCodes.DeadlockDetected };

    /// <summary>
    /// The wait before attempt <paramref name="failures"/> + 1: a random share of a ceiling that doubles from 40 ms up to 1 s, or null
    /// once <see cref="MaxRetries"/> attempts have been made again.
    /// </summary>
    internal static TimeSpan? DelayBefore(int failures, double random)
    {
        if (failures < 1 || failures > MaxRetries)
            return null;

        var ceiling = Math.Min(MaxDelay.TotalMilliseconds, FirstDelay.TotalMilliseconds * Math.Pow(2, failures - 1));
        return TimeSpan.FromMilliseconds(ceiling * random);
    }
}
