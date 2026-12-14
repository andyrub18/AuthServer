using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;

namespace AuthServer.AspNetCore.AdminApi;

/// <param name="Id">A given id, for imports: it becomes the user's <c>sub</c>. Null: the server picks one.</param>
internal sealed record CreateUserRequest(string Email, string? FirstName = null, string? LastName = null, string? Language = null, Guid? Id = null);

/// <summary>An exact lookup by email, in the body so the address never travels in a URL.</summary>
internal sealed record UserLookupRequest(string Email);

/// <summary>A user as the admin API shows them. AuthServer's own administrator flag isn't part of it: it never leaves the server.</summary>
internal sealed record UserResponse(
    Guid Id,
    string Email,
    bool EmailVerified,
    string FirstName,
    string LastName,
    string? Language,
    UserStatus Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? DisabledAt)
{
    public static UserResponse From(User user) => new(
        user.Id,
        user.Email ?? string.Empty,
        user.EmailConfirmed,
        user.FirstName,
        user.LastName,
        user.Language,
        user.Status,
        user.CreatedAt,
        user.DisabledAt);
}

internal sealed record SessionResponse(
    Guid Id, DateTimeOffset CreatedAt, DateTimeOffset LastSeenAt, DateTimeOffset ExpiresAt, IReadOnlyList<string> AuthenticationMethods)
{
    public static SessionResponse From(Session session) =>
        new(session.Id, session.CreatedAt, session.LastSeenAt, session.ExpiresAt, session.AuthenticationMethods);
}

/// <summary>A list, in an object so it can gain paging members later without breaking anyone.</summary>
internal sealed record ItemsResponse<T>(IReadOnlyList<T> Items);

/// <summary>An audit event (ADR-0006): ids and codes, never a name or an email address.</summary>
internal sealed record AuditEventResponse(
    Guid Id,
    DateTimeOffset OccurredAt,
    string Action,
    string Outcome,
    string? Reason,
    AuditPartyResponse Actor,
    AuditPartyResponse? Subject,
    string? ClientId,
    string? IpAddress,
    IReadOnlyDictionary<string, string> Data)
{
    public static AuditEventResponse From(AuditEvent auditEvent) => new(
        auditEvent.Id,
        auditEvent.OccurredAt,
        auditEvent.Action,
        auditEvent.Outcome,
        auditEvent.Reason,
        new AuditPartyResponse(auditEvent.ActorType, auditEvent.ActorId),
        auditEvent is { SubjectType: { } type, SubjectId: { } id } ? new AuditPartyResponse(type, id) : null,
        auditEvent.ClientId,
        auditEvent.IpAddress?.ToString(),
        AuditService.DataOf(auditEvent));
}

/// <summary>Who acted, or what was acted on: a type (<c>user</c>, <c>client</c>…) and an id.</summary>
internal sealed record AuditPartyResponse(string Type, string? Id);

/// <param name="Next">The <c>cursor</c> for the next page; null on the last one.</param>
internal sealed record AuditPageResponse(IReadOnlyList<AuditEventResponse> Items, Guid? Next);

/// <param name="Actions">What the link does: <c>verify_email</c>, <c>set_password</c>, or both (an invitation).</param>
/// <param name="ClientId">The app to offer going back to afterwards.</param>
/// <param name="RedirectUri">One of that client's redirect URIs; without it, the client's home URL.</param>
/// <param name="LifetimeSeconds">How long the link works; without it, the server's setting for these actions.</param>
internal sealed record ActionEmailRequest(
    IReadOnlyList<string> Actions, string? ClientId = null, string? RedirectUri = null, long? LifetimeSeconds = null);
