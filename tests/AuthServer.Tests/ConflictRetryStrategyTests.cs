using System.Net.Sockets;
using AuthServer.EntityFrameworkCore;
using Npgsql;

namespace AuthServer.Tests;

/// <summary>
/// Only conflicts between transactions are tried again (ADR-0008): PostgreSQL committed nothing, so a replay repeats nothing. A timeout
/// or a lost connection fails at once: its transaction may have committed, and trying again would load a struggling database.
/// </summary>
public sealed class ConflictRetryStrategyTests
{
    [Theory]
    [InlineData(PostgresErrorCodes.SerializationFailure)]
    [InlineData(PostgresErrorCodes.DeadlockDetected)]
    public void A_conflict_between_transactions_is_tried_again(string sqlState)
    {
        var conflict = new PostgresException("conflict", "ERROR", "ERROR", sqlState);

        Assert.True(ConflictRetryStrategy.IsConflict(conflict));
    }

    [Theory]
    [InlineData(PostgresErrorCodes.QueryCanceled)]
    [InlineData(PostgresErrorCodes.TooManyConnections)]
    [InlineData(PostgresErrorCodes.UniqueViolation)]
    [InlineData(PostgresErrorCodes.AdminShutdown)]
    public void Any_other_database_error_is_not(string sqlState)
    {
        var error = new PostgresException("error", "ERROR", "ERROR", sqlState);

        Assert.False(ConflictRetryStrategy.IsConflict(error));
    }

    [Fact]
    public void A_lost_connection_or_a_timeout_is_not()
    {
        Assert.False(ConflictRetryStrategy.IsConflict(new NpgsqlException("Exception while reading from stream", new SocketException())));
        Assert.False(ConflictRetryStrategy.IsConflict(new TimeoutException()));
    }

    [Fact]
    public void Waits_are_random_below_a_ceiling_that_doubles_up_to_a_second()
    {
        Assert.Equal(TimeSpan.FromMilliseconds(40), ConflictRetryStrategy.DelayBefore(1, 1.0));
        Assert.Equal(TimeSpan.FromMilliseconds(80), ConflictRetryStrategy.DelayBefore(2, 1.0));
        Assert.Equal(TimeSpan.FromMilliseconds(20), ConflictRetryStrategy.DelayBefore(1, 0.5));
        Assert.Equal(TimeSpan.Zero, ConflictRetryStrategy.DelayBefore(3, 0.0));
        Assert.Equal(TimeSpan.FromSeconds(1), ConflictRetryStrategy.DelayBefore(ConflictRetryStrategy.MaxRetries, 1.0));
    }

    [Fact]
    public void It_gives_up_after_its_last_retry()
    {
        Assert.NotNull(ConflictRetryStrategy.DelayBefore(ConflictRetryStrategy.MaxRetries, 0.5));
        Assert.Null(ConflictRetryStrategy.DelayBefore(ConflictRetryStrategy.MaxRetries + 1, 0.5));
    }
}
