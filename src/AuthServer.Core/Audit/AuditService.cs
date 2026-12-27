using System.Net;
using System.Text.Json;

namespace AuthServer.Core.Audit;

/// <summary>
/// Who is acting in the current request, and from where (ADR-0006). The ASP.NET Core layer fills it from the request: the console's
/// administrator, the admin API's service client, a signed-in user. Outside a request, the actor is the system.
/// </summary>
public interface IAuditContext
{
    AuditActor Actor { get; }

    IPAddress? IpAddress { get; }

    /// <summary>
    /// The request acts as <paramref name="actor"/> from now on: a sign-in that accepted a user's password, a link that names its
    /// user, a client that authenticated at a protocol endpoint.
    /// </summary>
    void Identify(AuditActor actor);
}

/// <summary>The current tenant's audit events.</summary>
public interface IAuditStore
{
    Task AddAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default);

    /// <summary>The events that match <paramref name="query"/>, newest first, at most <see cref="AuditQuery.Limit"/>.</summary>
    Task<IReadOnlyList<AuditEvent>> ListAsync(AuditQuery query, CancellationToken cancellationToken = default);

    /// <summary>
    /// Deletes events that occurred before <paramref name="cutoff"/>, oldest first and at most <paramref name="limit"/>, and returns
    /// how many. Only the retention calls it (<see cref="AuditRetentionService"/>): events are otherwise never deleted.
    /// </summary>
    Task<int> DeleteBeforeAsync(DateTimeOffset cutoff, int limit, CancellationToken cancellationToken = default);
}

/// <summary>One action to record. The actor and the IP address come from <see cref="IAuditContext"/>.</summary>
/// <param name="Reason">Why it failed, one of <see cref="AuditReasons"/>: the event's outcome is then a failure.</param>
/// <param name="Data">Non-personal values only: ids, codes, counts, scopes. Never an email address or anything a person typed.</param>
/// <param name="Actor">This event's actor, whoever the request's is: a refused sign-in is anonymous, even in a signed-in browser.</param>
public sealed record AuditRecord(
    string Action,
    AuditSubject? Subject = null,
    string? Reason = null,
    string? ClientId = null,
    IReadOnlyDictionary<string, string>? Data = null,
    AuditActor? Actor = null);

/// <param name="Before">The paging cursor: only events older than this one.</param>
public sealed record AuditQuery(
    Guid? Before = null,
    AuditSubject? Subject = null,
    string? Action = null,
    DateTimeOffset? Since = null,
    int Limit = AuditService.DefaultPageSize);

/// <param name="Next">The cursor for the next page; null on the last one.</param>
public sealed record AuditPage(IReadOnlyList<AuditEvent> Items, Guid? Next);

/// <summary>Records the security and administration actions of the current tenant, and reads them back (ADR-0006).</summary>
public sealed class AuditService(IAuditStore store, IAuditContext context, TimeProvider timeProvider)
{
    public const int DefaultPageSize = 50;
    public const int MaxPageSize = 200;

    /// <inheritdoc cref="IAuditContext.Identify" />
    public void Identify(AuditActor actor) => context.Identify(actor);

    /// <summary>
    /// Writes the event now. Not cancellable: an action that happened is recorded even if the caller has gone away. A failed write
    /// throws, so the request fails rather than go unrecorded.
    /// </summary>
    public Task RecordAsync(AuditRecord record)
    {
        ArgumentNullException.ThrowIfNull(record);

        var actor = record.Actor ?? context.Actor;
        return store.AddAsync(new AuditEvent
        {
            OccurredAt = timeProvider.GetUtcNow(),
            Action = record.Action,
            Outcome = record.Reason is null ? AuditOutcomes.Success : AuditOutcomes.Failure,
            Reason = record.Reason,
            ActorType = actor.Type,
            ActorId = actor.Id,
            SubjectType = record.Subject?.Type,
            SubjectId = record.Subject?.Id,
            ClientId = record.ClientId,
            IpAddress = context.IpAddress,
            Data = record.Data is { Count: > 0 } data ? JsonSerializer.Serialize(data) : null,
        }, CancellationToken.None);
    }

    /// <summary>A page of the tenant's events, newest first, with the cursor for the next one.</summary>
    public async Task<AuditPage> ListAsync(AuditQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);
        var limit = Math.Clamp(query.Limit, 1, MaxPageSize);

        // One more than asked: whether it exists says whether there's a next page.
        var events = await store.ListAsync(query with { Limit = limit + 1 }, cancellationToken);
        return events.Count > limit
            ? new AuditPage([.. events.Take(limit)], events[limit - 1].Id)
            : new AuditPage(events, null);
    }

    /// <summary>An event's <see cref="AuditEvent.Data"/>, read back; empty when it has none.</summary>
    public static IReadOnlyDictionary<string, string> DataOf(AuditEvent auditEvent)
    {
        ArgumentNullException.ThrowIfNull(auditEvent);
        return auditEvent.Data is null
            ? new Dictionary<string, string>()
            : JsonSerializer.Deserialize<Dictionary<string, string>>(auditEvent.Data) ?? [];
    }
}
