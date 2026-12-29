using System.Security.Cryptography;
using AuthServer.Core.Connections;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// The current tenant's connections (ADR-0030). A connection's secret is stored protected with Data Protection, under a purpose that names the
/// tenant and the connection: copied to another row, it can't be read there.
/// </summary>
internal sealed partial class ConnectionStore(AuthServerDbContext db, IDataProtectionProvider dataProtection, ILogger<ConnectionStore> logger)
    : IConnectionStore
{
    private const string DomainIndex = "ix_connection_domains_tenant_id_domain";

    public async Task<IReadOnlyList<ConnectionDetails>> ListAsync(CancellationToken cancellationToken = default)
    {
        var rows = await db.Connections.AsNoTracking().Include(connection => connection.Domains)
            .OrderBy(connection => connection.Name).ThenBy(connection => connection.Id)
            .ToListAsync(cancellationToken);
        return [.. rows.Select(row => row.ToDetails())];
    }

    public async Task<ConnectionDetails?> FindAsync(Guid id, CancellationToken cancellationToken = default) =>
        (await db.Connections.AsNoTracking().Include(connection => connection.Domains)
            .SingleOrDefaultAsync(connection => connection.Id == id, cancellationToken))?.ToDetails();

    public async Task<string?> FindSecretAsync(Guid id, CancellationToken cancellationToken = default)
    {
        if (await db.Connections.AsNoTracking().Where(connection => connection.Id == id)
            .Select(connection => new { connection.TenantId, connection.ProtectedSecret })
            .SingleOrDefaultAsync(cancellationToken) is not { } row)
            return null;

        return Unprotect(row.TenantId, id, row.ProtectedSecret);
    }

    public async Task<ConnectionWithSecret?> FindWithSecretAsync(Guid id, CancellationToken cancellationToken = default) =>
        await db.Connections.AsNoTracking().Include(connection => connection.Domains)
            .SingleOrDefaultAsync(connection => connection.Id == id, cancellationToken) is { } row
            ? new ConnectionWithSecret(row.ToDetails(), Unprotect(row.TenantId, id, row.ProtectedSecret))
            : null;

    private string? Unprotect(Guid tenantId, Guid id, string? secret)
    {
        if (secret is null)
            return null;

        try
        {
            return Protector(tenantId, id).Unprotect(secret);
        }
        catch (CryptographicException exception)
        {
            LogUnreadableSecret(logger, exception.GetType().Name, id);
            return null;
        }
    }

    // One at most: a domain belongs to one connection of the tenant.
    public Task<Guid?> FindRequiredForAsync(string domain, CancellationToken cancellationToken = default) =>
        db.Connections
            .Where(connection => connection.Enabled && connection.Required && connection.Domains.Any(row => row.Domain == domain))
            .Select(connection => (Guid?)connection.Id)
            .SingleOrDefaultAsync(cancellationToken);

    public Task<ConnectionSave> AddAsync(Connection connection, string? secret, int most, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(connection);

        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("A connection belongs to a tenant.");
        connection.ProtectedSecret = secret is null ? null : Protector(tenantId, connection.Id).Protect(secret);
        return SaveAsync(connection, async cancellation =>
        {
            // New connections of the tenant queue here: two at once can't both be its last one. Sign-ins don't wait for this lock.
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.tenants WHERE id = {tenantId} FOR NO KEY UPDATE", cancellation);
            if (await db.Connections.CountAsync(cancellation) >= most)
                return ConnectionSave.TooMany;

            db.Connections.Add(connection);
            await db.SaveChangesAsync(cancellation);
            return ConnectionSave.Saved;
        }, cancellationToken);
    }

    public Task<ConnectionSave> ChangeAsync(
        Guid id, Func<Connection, bool> change, string? secret, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);

        return SaveAsync(null, async cancellation =>
        {
            // Changes to the same connection queue here, and each reads it once it holds the row.
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.connections WHERE id = {id} FOR NO KEY UPDATE", cancellation);
            if (await db.Connections.Include(row => row.Domains).SingleOrDefaultAsync(row => row.Id == id, cancellation) is not { } connection)
                return ConnectionSave.NotFound;

            var account = connection.ClientId;
            if (change(connection))
            {
                if (secret is not null)
                    connection.ProtectedSecret = Protector(connection.TenantId, id).Protect(secret);
                await db.SaveChangesAsync(cancellation);

                // What was refused is no longer what will be sent (ADR-0036).
                if (secret is not null || connection.ClientId != account)
                    await db.DirectoryAttempts
                        .Where(attempt => attempt.ConnectionId == id && attempt.Subject == DirectoryAttempt.ServiceAccount)
                        .ExecuteDeleteAsync(cancellation);
            }

            return ConnectionSave.Saved;
        }, cancellationToken);
    }

    public Task<int?> DeleteAsync(Guid id, CancellationToken cancellationToken = default) =>
        db.Database.CreateExecutionStrategy().ExecuteAsync(async cancellation =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(cancellation);

            // Holds back a sign-in that would link someone (ExternalLoginStore.AddAsync): it finds no connection afterwards.
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.connections WHERE id = {id} FOR UPDATE", cancellation);
            if (!await db.Connections.AnyAsync(connection => connection.Id == id, cancellation))
                return (int?)null;

            var linked = await db.ExternalLogins.Where(login => login.ConnectionId == id).Select(login => login.UserId).ToListAsync(cancellation);
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.users WHERE id = ANY({linked}) ORDER BY id FOR UPDATE", cancellation);

            var links = await db.ExternalLogins.Where(login => login.ConnectionId == id).ExecuteDeleteAsync(cancellation);

            // A new concurrency stamp too: a request that read a user before writes the whole row, the old flag included.
            var concurrencyStamp = Guid.NewGuid().ToString();
            await db.Users
                .Where(user => linked.Contains(user.Id) && !db.ExternalLogins.Any(login => login.UserId == user.Id))
                .ExecuteUpdateAsync(set => set
                    .SetProperty(user => user.HasExternalLogin, false)
                    .SetProperty(user => user.ConcurrencyStamp, concurrencyStamp), cancellation);

            await db.Connections.Where(connection => connection.Id == id).ExecuteDeleteAsync(cancellation);
            await transaction.CommitAsync(cancellation);
            return links;
        }, cancellationToken);

    // Tried again whole when PostgreSQL refuses it for a conflict (ConflictRetryStrategy), so each attempt starts with nothing tracked.
    private async Task<ConnectionSave> SaveAsync(Connection? added, Func<CancellationToken, Task<ConnectionSave>> save, CancellationToken cancellationToken)
    {
        try
        {
            return await db.Database.CreateExecutionStrategy().ExecuteAsync(async cancellation =>
            {
                Forget(added);
                await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
                var outcome = await save(cancellation);
                await transaction.CommitAsync(cancellation);
                return outcome;
            }, cancellationToken);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException
        { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: DomainIndex })
        {
            return ConnectionSave.DomainTaken;
        }
        finally
        {
            // Or the scope's next save, an audit event, would try again what was refused.
            Forget(added);
        }
    }

    private void Forget(Connection? added)
    {
        // The domains first: detached after their connection, they would leave its list.
        var domains = added?.Domains.ToList();
        foreach (var domain in db.ChangeTracker.Entries<ConnectionDomain>().ToList())
            domain.State = EntityState.Detached;
        foreach (var connection in db.ChangeTracker.Entries<Connection>().ToList())
            connection.State = EntityState.Detached;
        if (domains is not null)
            added!.Domains = domains;
    }

    private IDataProtector Protector(Guid tenantId, Guid connectionId) =>
        dataProtection.CreateProtector("AuthServer.Connection.Secret", tenantId.ToString(), connectionId.ToString());

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Connection {ConnectionId}'s secret couldn't be read ({ExceptionType}): the Data Protection key ring may have changed. Type it again.")]
    private static partial void LogUnreadableSecret(ILogger logger, string exceptionType, Guid connectionId);
}

/// <summary>Users' links to connections (ADR-0030). Its statements join the transaction of <see cref="UserLockStore"/>.</summary>
internal sealed class ExternalLoginStore(AuthServerDbContext db) : IExternalLoginStore
{
    public async Task<IReadOnlyList<ExternalLoginSummary>> ListAsync(Guid userId, CancellationToken cancellationToken = default) =>
        await db.ExternalLogins.Where(login => login.UserId == userId)
            .Join(db.Connections, login => login.ConnectionId, connection => connection.Id, (login, connection) => new { login, connection.Name })
            .OrderBy(row => row.login.CreatedAt).ThenBy(row => row.login.Id)
            .Select(row => new ExternalLoginSummary(row.login.Id, row.login.ConnectionId, row.Name, row.login.CreatedAt, row.login.LastUsedAt))
            .ToListAsync(cancellationToken);

    public Task<Guid?> FindUserIdAsync(Guid connectionId, string subject, CancellationToken cancellationToken = default) =>
        db.ExternalLogins.Where(login => login.ConnectionId == connectionId && login.Subject == subject)
            .Select(login => (Guid?)login.UserId)
            .SingleOrDefaultAsync(cancellationToken);

    public Task<string?> FindSubjectAsync(Guid connectionId, Guid userId, CancellationToken cancellationToken = default) =>
        db.ExternalLogins.Where(login => login.ConnectionId == connectionId && login.UserId == userId)
            .Select(login => login.Subject)
            .SingleOrDefaultAsync(cancellationToken);

    public Task<int> CountAsync(Guid userId, CancellationToken cancellationToken = default) =>
        db.ExternalLogins.CountAsync(login => login.UserId == userId, cancellationToken);

    // One statement, which holds the connection's row: neither a second link at the same moment nor a connection just deleted is an
    // exception, and row-level security checks the tenant.
    public async Task<bool> AddAsync(ExternalLogin login, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(login);

        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("An external login belongs to a tenant.");
        return await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.external_logins (id, tenant_id, connection_id, user_id, subject, created_at, last_used_at)
            SELECT {login.Id}, connection.tenant_id, connection.id, {login.UserId}, {login.Subject}, {login.CreatedAt}, {login.LastUsedAt}
            FROM auth.connections AS connection
            WHERE connection.id = {login.ConnectionId} AND connection.tenant_id = {tenantId}
            FOR KEY SHARE
            ON CONFLICT DO NOTHING
            """, cancellationToken) == 1;
    }

    public Task TouchAsync(Guid connectionId, string subject, DateTimeOffset usedAt, CancellationToken cancellationToken = default) =>
        db.ExternalLogins.Where(login => login.ConnectionId == connectionId && login.Subject == subject)
            .ExecuteUpdateAsync(set => set.SetProperty(login => login.LastUsedAt, usedAt), cancellationToken);

    public async Task<Guid?> RemoveAsync(Guid userId, Guid id, CancellationToken cancellationToken = default)
    {
        var mine = db.ExternalLogins.Where(login => login.UserId == userId && login.Id == id);
        var connectionId = await mine.Select(login => (Guid?)login.ConnectionId).SingleOrDefaultAsync(cancellationToken);
        return connectionId is not null && await mine.ExecuteDeleteAsync(cancellationToken) == 1 ? connectionId : null;
    }

    public async Task<IReadOnlyList<Guid>> RemoveOthersAsync(Guid userId, Guid keptId, CancellationToken cancellationToken = default)
    {
        var others = db.ExternalLogins.Where(login => login.UserId == userId && login.Id != keptId);
        var connectionIds = await others.Select(login => login.ConnectionId).ToListAsync(cancellationToken);
        if (connectionIds.Count > 0)
            await others.ExecuteDeleteAsync(cancellationToken);
        return connectionIds;
    }
}

/// <summary>The SAML requests that were answered (ADR-0034).</summary>
internal sealed class AnsweredRequestStore(AuthServerDbContext db) : IAnsweredRequestStore
{
    public async Task<bool> AddAsync(string requestId, DateTimeOffset forgetAt, DateTimeOffset now, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(requestId);

        // Each in a transaction of its own: rows kept a little longer do no harm, and an answer waits for nobody else's.
        await db.AnsweredRequests.Where(request => request.ForgetAt < now).ExecuteDeleteAsync(cancellationToken);

        // The key decides between two answers at once, on any server.
        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("A request belongs to a tenant.");
        return await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.answered_requests (tenant_id, request_id, forget_at)
            VALUES ({tenantId}, {requestId}, {forgetAt})
            ON CONFLICT DO NOTHING
            """, cancellationToken) == 1;
    }
}

/// <summary>The passwords sent to directories (ADR-0035). Each statement is its own transaction: nothing is held while a directory answers.</summary>
internal sealed class DirectoryAttemptStore(AuthServerDbContext db) : IDirectoryAttemptStore
{
    public Task<DirectoryAttempt?> FindAsync(Guid connectionId, string subject, CancellationToken cancellationToken = default) =>
        db.DirectoryAttempts.AsNoTracking()
            .SingleOrDefaultAsync(attempt => attempt.ConnectionId == connectionId && attempt.Subject == subject, cancellationToken);

    public async Task<int?> TakeAsync(
        Guid connectionId, string subject, int most, DateTimeOffset lastAt, DateTimeOffset endedAt, CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrEmpty(subject);

        await db.DirectoryAttempts
            .Where(attempt => attempt.LastAt <= endedAt && attempt.Subject != DirectoryAttempt.ServiceAccount)
            .ExecuteDeleteAsync(cancellationToken);

        // One statement, which holds the person's row: attempts at once queue on it, on any server, and each sees the count that the one
        // before left. No row comes back once the count is reached. The connection may have been deleted meanwhile.
        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("An attempt belongs to a tenant.");
        var counts = await db.Database.SqlQuery<int>($"""
            INSERT INTO auth.directory_attempts AS attempt (tenant_id, connection_id, subject, count, last_at)
            SELECT connection.tenant_id, connection.id, {subject}, 1, {lastAt}
            FROM auth.connections AS connection
            WHERE connection.id = {connectionId} AND connection.tenant_id = {tenantId}
            FOR KEY SHARE
            ON CONFLICT (tenant_id, connection_id, subject) DO UPDATE
            SET count = CASE WHEN attempt.last_at <= {endedAt} THEN 1 ELSE attempt.count + 1 END, last_at = excluded.last_at
            WHERE attempt.last_at <= {endedAt} OR attempt.count < {most}
            RETURNING attempt.count AS "Value"
            """).ToListAsync(cancellationToken);
        return counts is [var count] ? count : null;
    }

    public async Task GiveBackAsync(Guid connectionId, string subject, int count, CancellationToken cancellationToken = default)
    {
        // Each statement looks at the count again once it holds the row, so none ever goes below zero, which would let more through.
        var mine = db.DirectoryAttempts.Where(attempt => attempt.ConnectionId == connectionId && attempt.Subject == subject);
        if (await mine.Where(attempt => attempt.Count > count)
                .ExecuteUpdateAsync(set => set.SetProperty(attempt => attempt.Count, attempt => attempt.Count - count), cancellationToken) == 0)
            await mine.Where(attempt => attempt.Count <= count).ExecuteDeleteAsync(cancellationToken);
    }
}
