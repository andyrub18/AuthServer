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

    /// <summary>When the user signed in: the session's <c>auth_time</c>.</summary>
    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset LastSeenAt { get; set; }

    /// <summary>When the session ends unless it's used before; each use moves it forward.</summary>
    public DateTimeOffset ExpiresAt { get; set; }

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

/// <summary>The current tenant's sessions.</summary>
public interface ISessionStore
{
    Task AddAsync(Session session, CancellationToken cancellationToken = default);

    /// <summary>The session, with what its user's row says now: the check every request makes reads both at once.</summary>
    Task<SessionWithUser?> FindWithUserAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>The user's sessions that haven't expired at <paramref name="now"/>, newest first.</summary>
    Task<IReadOnlyList<Session>> ListActiveAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken = default);

    /// <summary>How many sessions each of these users has that haven't expired at <paramref name="now"/>. Users with none are left out.</summary>
    Task<IReadOnlyDictionary<Guid, int>> CountActiveAsync(
        IReadOnlyCollection<Guid> userIds, DateTimeOffset now, CancellationToken cancellationToken = default);

    Task TouchAsync(Guid id, DateTimeOffset lastSeenAt, DateTimeOffset expiresAt, CancellationToken cancellationToken = default);

    Task DeleteAsync(Guid id, CancellationToken cancellationToken = default);

    /// <summary>Deletes every session of the user, and returns how many there were.</summary>
    Task<int> DeleteForUserAsync(Guid userId, CancellationToken cancellationToken = default);

    /// <summary>Deletes every session of the user but one, and returns how many it deleted.</summary>
    Task<int> DeleteForUserExceptAsync(Guid userId, Guid keptId, CancellationToken cancellationToken = default);

    Task DeleteExpiredForUserAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken = default);
}
