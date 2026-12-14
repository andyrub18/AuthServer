using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.Sessions;

public sealed class SessionSettings
{
    /// <summary>How long a session lasts without being used.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromHours(8);
}

/// <summary>Opens, checks and ends server-side sessions (ADR-0002).</summary>
public sealed class SessionService(
    ISessionStore sessions, UserManager<User> userManager, TimeProvider timeProvider, IOptions<SessionSettings> settings)
{
    /// <summary>A live session's last-seen time and expiry are written at most this often.</summary>
    public static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

    private TimeSpan Lifetime => settings.Value.Lifetime;

    /// <summary>Opens a session for a user who just signed in, and clears their expired ones.</summary>
    public async Task<Session> StartAsync(User user, IEnumerable<string> authenticationMethods, CancellationToken cancellationToken = default)
    {
        var now = timeProvider.GetUtcNow();
        await sessions.DeleteExpiredForUserAsync(user.Id, now, cancellationToken);

        var session = new Session
        {
            UserId = user.Id,
            CreatedAt = now,
            LastSeenAt = now,
            ExpiresAt = now + Lifetime,
            AuthenticationMethods = [.. authenticationMethods.Distinct(StringComparer.Ordinal)],
        };
        await sessions.AddAsync(session, cancellationToken);
        return session;
    }

    /// <summary>
    /// The session named by a cookie, if it's still the user's and hasn't expired; null otherwise. A live session slides forward.
    /// </summary>
    public async Task<Session?> ValidateAsync(Guid sessionId, Guid userId, CancellationToken cancellationToken = default)
    {
        var session = await sessions.FindAsync(sessionId, cancellationToken);
        var now = timeProvider.GetUtcNow();
        if (session is null || !IsLive(session, userId, now))
            return null;

        if (NeedsTouch(session, now))
        {
            session.LastSeenAt = now;
            session.ExpiresAt = now + Lifetime;
            await sessions.TouchAsync(session.Id, session.LastSeenAt, session.ExpiresAt, cancellationToken);
        }

        return session;
    }

    public Task<IReadOnlyList<Session>> ListActiveAsync(Guid userId, CancellationToken cancellationToken = default) =>
        sessions.ListActiveAsync(userId, timeProvider.GetUtcNow(), cancellationToken);

    public Task<IReadOnlyDictionary<Guid, int>> CountActiveAsync(IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken = default) =>
        sessions.CountActiveAsync(userIds, timeProvider.GetUtcNow(), cancellationToken);

    /// <summary>Ends one session: signing out in one browser. The user's refresh tokens are offline and stay valid.</summary>
    public Task EndAsync(Guid sessionId, CancellationToken cancellationToken = default) => sessions.DeleteAsync(sessionId, cancellationToken);

    /// <summary>
    /// Ends every session of the user, and rotates their security stamp so refresh tokens issued before stop working:
    /// "sign out everywhere", or an administrator cutting a user off.
    /// </summary>
    public async Task<int> EndAllAsync(User user, CancellationToken cancellationToken = default)
    {
        // The stamp first: a sign-in that lands in between gets the new stamp, and its row is then deleted with the others.
        var result = await userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
            throw new InvalidOperationException(
                "The security stamp could not be rotated: " + string.Join(", ", result.Errors.Select(error => error.Code)));

        return await sessions.DeleteForUserAsync(user.Id, cancellationToken);
    }

    internal static bool IsLive(Session session, Guid userId, DateTimeOffset now) => session.UserId == userId && session.ExpiresAt > now;

    internal static bool NeedsTouch(Session session, DateTimeOffset now) => now - session.LastSeenAt >= TouchInterval;
}
