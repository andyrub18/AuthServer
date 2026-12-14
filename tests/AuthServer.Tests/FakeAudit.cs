using System.Net;
using AuthServer.Core.Audit;

namespace AuthServer.Tests;

/// <summary>An <see cref="AuditService"/> that keeps its events in memory, for services built by hand.</summary>
internal sealed class FakeAudit : IAuditStore, IAuditContext
{
    public FakeAudit(TimeProvider? timeProvider = null) => Service = new AuditService(this, this, timeProvider ?? TimeProvider.System);

    public AuditService Service { get; }

    public List<AuditEvent> Events { get; } = [];

    public AuditActor Actor { get; private set; } = AuditActor.System;

    public IPAddress? IpAddress { get; set; }

    public void Identify(AuditActor actor) => Actor = actor;

    public Task AddAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default)
    {
        Events.Add(auditEvent);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<AuditEvent>> ListAsync(AuditQuery query, CancellationToken cancellationToken = default) =>
        Task.FromResult<IReadOnlyList<AuditEvent>>([.. Events.OrderByDescending(e => e.Id).Take(query.Limit)]);
}
