using Npgsql;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>Requests for one user that wait for their row in a known order (ADR-0022), without a delay to guess.</summary>
internal static class UserQueue
{
    // Long, since it ends as soon as the step waits: a run's first request compiles the server's code, which takes seconds alone and
    // more on a busy machine.
    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(60);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>
    /// Holds the user's row, starts each of <paramref name="steps"/> once the one before it is waiting for the row, then lets the row
    /// go and waits for them all. PostgreSQL serves them in that order. A step that comes back for the row (a second save, a code
    /// after a password) queues again, behind the steps that already wait.
    /// </summary>
    public static Task QueueOnUserAsync(this AuthServerFactory factory, Guid userId, params Func<Task>[] steps) =>
        QueueAsync(factory, "SELECT 1 FROM auth.users WHERE id = @id FOR UPDATE", userId, steps, _ => Task.CompletedTask);

    /// <summary>As <see cref="QueueOnUserAsync"/>, for changes to a tenant's settings: they wait for the tenant's row.</summary>
    public static Task QueueOnTenantAsync(this AuthServerFactory factory, Guid tenantId, params Func<Task>[] steps) =>
        QueueAsync(factory, "SELECT 1 FROM auth.tenants WHERE id = @id FOR NO KEY UPDATE", tenantId, steps, _ => Task.CompletedTask);

    /// <summary>
    /// Holds the user's sessions, starts <paramref name="step"/>, which ends them, and runs <paramref name="hangUp"/> once it waits
    /// for them: its caller goes away with the user already changed. The step must go on, and is waited for.
    /// </summary>
    public static Task HangUpWhileSessionsEndAsync(this AuthServerFactory factory, Guid userId, Func<Task> step, Action hangUp) =>
        QueueAsync(factory, "SELECT 1 FROM auth.sessions WHERE user_id = @id FOR UPDATE", userId, [step], async started =>
        {
            hangUp();
            // A step that listens to its caller ends here, while the sessions are still held.
            Assert.NotSame(started[0], await Task.WhenAny(started[0], Task.Delay(TimeSpan.FromMilliseconds(500), Cancellation)));
        });

    private static async Task QueueAsync(
        AuthServerFactory factory, string holding, Guid id, Func<Task>[] steps, Func<IReadOnlyList<Task>, Task> onceWaiting)
    {
        // A connection of the test's own: held through EF Core, the steps would run inside its execution strategy and never retry.
        await using var connection = new NpgsqlConnection(factory.SuperuserConnectionString);
        await connection.OpenAsync(Cancellation);
        await using var transaction = await connection.BeginTransactionAsync(Cancellation);
        await using (var hold = new NpgsqlCommand(holding, connection, transaction))
        {
            hold.Parameters.AddWithValue("id", id);
            Assert.NotNull(await hold.ExecuteScalarAsync(Cancellation));
        }

        var started = new List<Task>();
        foreach (var step in steps)
        {
            var task = step();
            started.Add(task);
            await UntilWaitingAsync(connection, transaction, task, started.Count);
        }

        await onceWaiting(started);
        await transaction.CommitAsync(Cancellation);
        await Task.WhenAll(started);
    }

    private static async Task UntilWaitingAsync(NpgsqlConnection connection, NpgsqlTransaction transaction, Task step, int count)
    {
        var deadline = DateTimeOffset.UtcNow + Patience;
        int waiting;
        while ((waiting = await WaitingAsync(connection, transaction)) != count)
        {
            // One that ended never waited: its failure says why.
            if (step.IsCompleted)
            {
                await step;
                Assert.Fail($"Step {count} ended without waiting for the rows held.");
            }

            if (DateTimeOffset.UtcNow > deadline)
                Assert.Fail($"Step {count} started, and after {Patience.TotalSeconds} seconds {waiting} wait for the rows held.");
            await Task.Delay(25, Cancellation);
        }
    }

    // The first waits for this transaction and the next ones for the one before them, so the chain is followed. Read from pg_locks,
    // which is always current: pg_stat_activity keeps what it answered first for the rest of the transaction.
    private static async Task<int> WaitingAsync(NpgsqlConnection connection, NpgsqlTransaction transaction)
    {
        await using var command = new NpgsqlCommand(
            """
            WITH RECURSIVE waiting (pid) AS (
                SELECT pg_backend_pid()
                UNION
                SELECT blocked.pid
                FROM waiting
                JOIN pg_locks blocked ON NOT blocked.granted AND waiting.pid = ANY (pg_blocking_pids(blocked.pid)))
            SELECT count(*)::int - 1 FROM waiting
            """, connection, transaction);
        return (int)(await command.ExecuteScalarAsync(Cancellation))!;
    }
}
