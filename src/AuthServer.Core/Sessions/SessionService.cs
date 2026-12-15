using System.Globalization;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.Sessions;

public sealed class SessionSettings
{
    /// <summary>How long a session lasts without being used.</summary>
    public TimeSpan Lifetime { get; set; } = TimeSpan.FromHours(8);
}

/// <summary>Why all of a user's sessions ended, as the <c>user.sessions_ended</c> audit event records it (ADR-0006).</summary>
public static class SessionEndCauses
{
    /// <summary>The user signed out everywhere.</summary>
    public const string User = "user";

    /// <summary>An administrator ended them, in the console or through the admin API.</summary>
    public const string Administrator = "administrator";

    /// <summary>The user set a password through an emailed link.</summary>
    public const string PasswordSet = "password_set";

    /// <summary>The user was disabled.</summary>
    public const string Disabled = "disabled";

    /// <summary>An administrator changed the user's email address, which they must now verify (ADR-0007).</summary>
    public const string EmailChanged = "email_changed";

    /// <summary>The user is being erased (ADR-0007).</summary>
    public const string Deleted = "deleted";
}

/// <summary>Opens, checks and ends server-side sessions (ADR-0002).</summary>
public sealed class SessionService(
    ISessionStore sessions,
    UserManager<User> userManager,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    AuditService audit,
    TimeProvider timeProvider,
    IOptions<SessionSettings> settings)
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
    /// Ends every session of the user, rotates their security stamp so refresh tokens issued before stop working, and revokes their
    /// grants and tokens so introspection and the admin API agree (ADR-0005): "sign out everywhere", a password set, or an administrator
    /// cutting a user off. <paramref name="cause"/> is one of <see cref="SessionEndCauses"/>, for the audit event.
    /// </summary>
    public async Task<int> EndAllAsync(User user, string cause, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(cause);

        // The stamp first: a sign-in that lands in between gets the new stamp, and its row is then deleted with the others.
        var result = await userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
            throw new InvalidOperationException(
                "The security stamp could not be rotated: " + string.Join(", ", result.Errors.Select(error => error.Code)));

        var ended = await sessions.DeleteForUserAsync(user.Id, cancellationToken);

        // The grants before the tokens: a token issued in between belongs to a revoked grant, which the server refuses anyway.
        // Only sign-ins' ad-hoc grants: a permanent authorization records the user's consent to a client, which no session holds.
        // Both scan the tenant's rows by subject (no index leads with it), as OpenIddict's own stores do. Not cancellable: once the
        // sessions are gone, the tokens must follow, even if the caller has gone away.
        var subject = user.Id.ToString();
        await authorizations.RevokeAsync(subject, client: null, status: null, type: AuthorizationTypes.AdHoc, CancellationToken.None);
        await tokens.RevokeBySubjectAsync(subject, CancellationToken.None);

        await audit.RecordAsync(new AuditRecord(AuditActions.UserSessionsEnded, AuditSubject.User(user.Id),
            Data: new Dictionary<string, string> { ["count"] = ended.ToString(CultureInfo.InvariantCulture), ["cause"] = cause }));
        return ended;
    }

    internal static bool IsLive(Session session, Guid userId, DateTimeOffset now) => session.UserId == userId && session.ExpiresAt > now;

    internal static bool NeedsTouch(Session session, DateTimeOffset now) => now - session.LastSeenAt >= TouchInterval;
}
