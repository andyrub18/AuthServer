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
}
