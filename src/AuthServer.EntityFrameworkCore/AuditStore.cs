using System.Globalization;
using AuthServer.Core.Audit;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.EntityFrameworkCore;

internal sealed class AuditStore(AuthServerDbContext db) : IAuditStore
{
    public async Task AddAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        db.AuditEvents.Add(auditEvent);
        await db.SaveChangesAsync(cancellationToken);
        db.Entry(auditEvent).State = EntityState.Detached;
    }

    public async Task<IReadOnlyList<AuditEvent>> ListAsync(AuditQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var events = db.AuditEvents.AsNoTracking();

        // Version 7 ids are in time order: the newest first, and the cursor is the last id of the previous page.
        if (query.Before is { } before)
            events = events.Where(e => e.Id.CompareTo(before) < 0);
        if (query.Subject is { } subject)
            events = events.Where(e => e.SubjectType == subject.Type && e.SubjectId == subject.Id);
        if (query.Action is { } action)
            events = events.Where(e => e.Action == action);
        if (query.Since is { } since)
            events = events.Where(e => e.OccurredAt >= since);

        return await events.OrderByDescending(e => e.Id).Take(query.Limit).ToListAsync(cancellationToken);
    }

    // Tried again whole when PostgreSQL refuses it for a conflict, such as a deadlock with another instance's sweep (ConflictRetryStrategy).
    // Version 7 ids count from 1970, and .NET makes none for an earlier time: nothing is that old, whatever the retention.
    public Task<int> DeleteBeforeAsync(DateTimeOffset cutoff, int limit, CancellationToken cancellationToken = default) =>
        cutoff <= DateTimeOffset.UnixEpoch
            ? Task.FromResult(0)
            : db.Database.CreateExecutionStrategy().ExecuteAsync(
                (cutoff, limit), (_, state, cancellation) => SweepAsync(state.cutoff, state.limit, cancellation), null, cancellationToken);

    private async Task<int> SweepAsync(DateTimeOffset cutoff, int limit, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);

        // The append-only trigger lets through what's older than this, until the transaction ends (the setting's third argument).
        var before = cutoff.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.ffffff'Z'", CultureInfo.InvariantCulture);
        await db.Database.ExecuteSqlAsync($"SELECT set_config({RowLevelSecurity.AuditSweepSetting}, {before}, true)", cancellationToken);

        // An id is made with its event, so ids up to the cutoff's hold every older event: a range of the index by tenant and id, where
        // the time alone would read all of the tenant's events.
        var lastId = Guid.CreateVersion7(cutoff);
        var deleted = await db.AuditEvents
            .Where(e => e.Id.CompareTo(lastId) < 0 && e.OccurredAt < cutoff)
            .OrderBy(e => e.Id)
            .Take(limit)
            .ExecuteDeleteAsync(cancellationToken);

        await transaction.CommitAsync(cancellationToken);
        return deleted;
    }
}
