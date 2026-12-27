using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Sessions;

/// <summary>
/// A user's signed-in state in one browser, kept on the server (ADR-0002). Its id is the <c>sid</c> claim of the session cookie
/// and of ID tokens. Deleting the row ends the session at the browser's next request.
/// </summary>
public sealed class Session : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public Guid UserId { get; set; }

    /// <summary>When the user signed in: the session's <c>auth_time</c>, and what its maximum counts from (ADR-0029).</summary>
    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When it was last used, to the minute (<see cref="SessionService.TouchInterval"/>). When it ends isn't stored: <see cref="SessionService.EndOf"/>.</summary>
    public DateTimeOffset LastSeenAt { get; set; }

    /// <summary>How the user signed in (<c>amr</c> values), such as <c>pwd</c>.</summary>
    public string[] AuthenticationMethods { get; set; } = [];
}

/// <summary>A session, with what its user's row says now that decides whether it goes on.</summary>
/// <param name="UserStamp">The user's security stamp.</param>
/// <param name="UserMfaRequired">The user's own requirement of a second factor, <see cref="Users.User.MfaRequired"/> (ADR-0028).</param>
public sealed record SessionWithUser(Session Session, string? UserStamp, bool UserMfaRequired)
{
    /// <summary>The id only: a record's own text would hold the stamp, which never goes into a log.</summary>
    public override string ToString() => $"{nameof(SessionWithUser)} {{ SessionId = {Session.Id} }}";
}

/// <summary>
/// What tells a live session from one past its limits at one moment, by the tenant's settings of that moment (ADR-0029): it was used
/// after <paramref name="UsedAfter"/> and opened after <paramref name="OpenedAfter"/>.
/// </summary>
public readonly record struct SessionCutoffs(DateTimeOffset UsedAfter, DateTimeOffset OpenedAfter);

/// <summary>The current tenant's sessions.</summary>
public interface ISessionStore
{
    Task AddAsync(Session session, CancellationToken cancellationToken = default);

    /// <summary>The session, with what its user's row says now: the check every request makes reads both at once.</summary>
    Task<SessionWithUser?> FindWithUserAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>The user's live sessions, newest first.</summary>
    Task<IReadOnlyList<Session>> ListActiveAsync(Guid userId, SessionCutoffs cutoffs, CancellationToken cancellationToken = default);

    /// <summary>How many live sessions each of these users has. Users with none are left out.</summary>
    Task<IReadOnlyDictionary<Guid, int>> CountActiveAsync(
        IReadOnlyCollection<Guid> userIds, SessionCutoffs cutoffs, CancellationToken cancellationToken = default);

    Task TouchAsync(Guid id, DateTimeOffset lastSeenAt, CancellationToken cancellationToken = default);

    Task DeleteAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>Deletes every session of the user, and returns how many there were.</summary>
    Task<int> DeleteForUserAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>Deletes every session of the user but one, and returns how many it deleted.</summary>
    Task<int> DeleteForUserExceptAsync(Guid userId, Guid keptId, CancellationToken cancellationToken = default);

    /// <summary>Deletes the user's sessions that aren't live any more.</summary>
    Task DeleteExpiredForUserAsync(Guid userId, SessionCutoffs cutoffs, CancellationToken cancellationToken = default);
}
