using System.Globalization;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.Sessions;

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

    /// <summary>
    /// The user's email address changed: by an administrator, and the user must now verify it (ADR-0007), or through a link the
    /// user asked for on the account page (ADR-0014).
    /// </summary>
    public const string EmailChanged = "email_changed";

    /// <summary>The user changed their password on the account page: every session but the one they changed it in (ADR-0014).</summary>
    public const string PasswordChanged = "password_changed";

    /// <summary>The user is being erased (ADR-0007).</summary>
    public const string Deleted = "deleted";

    /// <summary>The user set up an authenticator app: every other session, opened without it (ADR-0021).</summary>
    public const string MfaEnabled = "mfa_enabled";

    /// <summary>
    /// The user's authenticator app was removed: by the user, every other one (ADR-0021); by an administrator, with the user's
    /// passkeys if they have any, all of them (ADR-0026).
    /// </summary>
    public const string MfaRemoved = "mfa_removed";

    /// <summary>The user removed one of their passkeys: every session but the one they removed it in (ADR-0026).</summary>
    public const string PasskeyRemoved = "passkey_removed";

    /// <summary>
    /// The user needs a second factor, by the tenant's requirement (ADR-0021) or their own (ADR-0028), and the session was opened
    /// without one.
    /// </summary>
    public const string MfaRequired = "mfa_required";

    /// <summary>An identity provider vouched for the user's address, which nobody had confirmed: whoever had the account is out (ADR-0030).</summary>
    public const string ExternalLoginAdded = "external_login_added";

    /// <summary>
    /// A link to an identity provider was removed: by the user, every other session; by an administrator, all of them (ADR-0030).
    /// </summary>
    public const string ExternalLoginRemoved = "external_login_removed";
}

/// <summary>
/// Opens, checks and ends server-side sessions (ADR-0002). How long one lasts, unused and at most, is the tenant's to say (ADR-0029), and
/// is read from its settings each time: a change counts at once for the sessions already open.
/// </summary>
public sealed class SessionService(
    ISessionStore sessions,
    UserManager<User> userManager,
    IUserLockStore locks,
    IOpenIddictAuthorizationManager authorizations,
    IOpenIddictTokenManager tokens,
    AuditService audit,
    TimeProvider timeProvider,
    ITenantContext tenantContext,
    IOptions<LifetimeSettings> serverLifetimes)
{
    /// <summary>A live session's last-seen time is written at most this often.</summary>
    public static readonly TimeSpan TouchInterval = TimeSpan.FromMinutes(1);

    private Lifetimes InEffect => Lifetimes.InEffect(tenantContext.Current, serverLifetimes.Value);

    /// <summary>Opens a session for a user who just signed in, and clears their expired ones.</summary>
    public async Task<Session> StartAsync(User user, IEnumerable<string> authenticationMethods, CancellationToken cancellationToken = default)
    {
        var now = timeProvider.GetUtcNow();
        await sessions.DeleteExpiredForUserAsync(user.Id, CutoffsAt(now, InEffect), cancellationToken);

        var session = new Session
        {
            UserId = user.Id,
            CreatedAt = now,
            LastSeenAt = now,
            AuthenticationMethods = [.. authenticationMethods.Distinct(StringComparer.Ordinal)],
        };
        await sessions.AddAsync(session, cancellationToken);
        return session;
    }

    /// <summary>
    /// The session named by a cookie, if it's still the user's, is within its limits, and the cookie carries the user's current security
    /// stamp; null otherwise. Using a live session moves its unused limit forward, never its maximum. It comes with the user's own
    /// requirement of a second factor (ADR-0028), read with it: the caller, who knows how the session was opened, refuses one that
    /// lacks it (<see cref="EndRefusedAsync"/>).
    /// </summary>
    /// <remarks>
    /// The stamp is compared on every request, not only at the stamp check's interval: a password change keeps the browser's
    /// session and gives it a cookie with the new stamp (ADR-0014), so a copy of the cookie from before must stop working at once.
    /// A cookie with another stamp ends its session, as the stamp check does (ADR-0002): someone holds a copy, or the session
    /// outlived a change that should have ended it. The browser that changed the password then signs in again.
    /// </remarks>
    public async Task<SessionWithUser?> ValidateAsync(Guid sessionId, Guid userId, string? cookieStamp, CancellationToken cancellationToken = default)
    {
        var found = await sessions.FindWithUserAsync(sessionId, cancellationToken);
        var now = timeProvider.GetUtcNow();
        if (found is not { Session: var session } || session.UserId != userId)
            return null;

        // Past its limits, it's gone for good: a limit made longer later doesn't bring it back (ADR-0029).
        if (!IsLive(session, CutoffsAt(now, InEffect)) || !string.Equals(cookieStamp, found.UserStamp, StringComparison.Ordinal))
        {
            await sessions.DeleteAsync(session.Id, cancellationToken);
            return null;
        }

        if (NeedsTouch(session, now))
        {
            session.LastSeenAt = now;
            await sessions.TouchAsync(session.Id, session.LastSeenAt, cancellationToken);
        }

        return found;
    }

    public Task<IReadOnlyList<Session>> ListActiveAsync(Guid userId, CancellationToken cancellationToken = default) =>
        sessions.ListActiveAsync(userId, CutoffsAt(timeProvider.GetUtcNow(), InEffect), cancellationToken);

    public Task<IReadOnlyDictionary<Guid, int>> CountActiveAsync(IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken = default) =>
        sessions.CountActiveAsync(userIds, CutoffsAt(timeProvider.GetUtcNow(), InEffect), cancellationToken);

    /// <summary>When the session ends unless it's used before, by the tenant's settings of now.</summary>
    public DateTimeOffset EndOf(Session session) => EndOf(session, InEffect);

    /// <summary>Ends one session: signing out in one browser. The user's refresh tokens are offline and stay valid.</summary>
    public Task EndAsync(Guid sessionId, CancellationToken cancellationToken = default) => sessions.DeleteAsync(sessionId, cancellationToken);

    /// <summary>
    /// Ends one session the server refuses (ADR-0021: opened without the second factor its user needs), and records
    /// <c>user.sessions_ended</c> with <paramref name="cause"/>, by the system. The user's refresh tokens are refused on their own.
    /// </summary>
    public async Task EndRefusedAsync(Guid userId, Guid sessionId, string cause)
    {
        ArgumentException.ThrowIfNullOrEmpty(cause);

        await sessions.DeleteAsync(sessionId, CancellationToken.None);
        await audit.RecordAsync(new AuditRecord(AuditActions.UserSessionsEnded, AuditSubject.User(userId), Actor: AuditActor.System,
            Data: new Dictionary<string, string> { ["count"] = "1", ["cause"] = cause }));
    }

    /// <summary>
    /// Ends every session of the user, rotates their security stamp so refresh tokens issued before stop working, and revokes their
    /// grants and tokens so introspection and the admin API agree (ADR-0005): "sign out everywhere", a password set, or an administrator
    /// cutting a user off. <paramref name="cause"/> is one of <see cref="SessionEndCauses"/>, for the audit event.
    /// <paramref name="user"/> is read again first: a change the caller hasn't saved is lost.
    /// </summary>
    public Task<int> EndAllAsync(User user, string cause, CancellationToken cancellationToken = default) =>
        EndAllAsync(user, cause, change: null, cancellationToken);

    /// <summary>
    /// The same, saving <paramref name="change"/> with the new stamp, in the transaction that holds the user's row. It may run more than
    /// once: it changes nothing outside the user and the database.
    /// </summary>
    internal async Task<int> EndAllAsync(User user, string cause, Func<User, Task>? change, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(cause);

        // The stamp first: a sign-in that lands in between gets the new stamp, and its row is then deleted with the others.
        // Holding the user's row, on the user as read again: many callers have just saved a new password or address, and a wrong
        // password counted since (ADR-0022) would fail this save on the concurrency stamp, leaving their change half done.
        await locks.RunLockedAsync(user, async () =>
        {
            if (change is not null)
                await change(user);
            var result = await userManager.UpdateSecurityStampAsync(user);
            return result.Succeeded
                ? result
                : throw new InvalidOperationException(
                    "The security stamp could not be rotated: " + string.Join(", ", result.Errors.Select(error => error.Code)));
        }, cancellationToken);

        // Not cancellable from here on: the stamp is saved, and the change with it. A caller that hung up now would leave the tokens
        // unrevoked and the events unwritten, and trying again wouldn't record a disable that is already there.
        var ended = await sessions.DeleteForUserAsync(user.Id, CancellationToken.None);
        await RevokeAndRecordAsync(user, ended, cause);
        return ended;
    }

    /// <summary>
    /// Ends every session of the user but <paramref name="keptSessionId"/>, and revokes their grants and tokens, as
    /// <see cref="EndAllAsync"/> does (ADR-0014). The caller has just changed the security stamp, which the kept session's cookie
    /// is then issued again with. Not cancellable: the stamp already changed.
    /// </summary>
    public async Task<int> EndOthersAsync(User user, Guid keptSessionId, string cause)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(cause);

        var ended = await sessions.DeleteForUserExceptAsync(user.Id, keptSessionId, CancellationToken.None);
        await RevokeAndRecordAsync(user, ended, cause);
        return ended;
    }

    private async Task RevokeAndRecordAsync(User user, int ended, string cause)
    {
        // The grants before the tokens: a token issued in between belongs to a revoked grant, which the server refuses anyway.
        // Only sign-ins' ad-hoc grants: a permanent authorization records the user's consent to a client, which no session holds.
        // Both scan the tenant's rows by subject (no index leads with it), as OpenIddict's own stores do. Not cancellable: once the
        // sessions are gone, the tokens must follow, even if the caller has gone away.
        var subject = user.Id.ToString();
        await authorizations.RevokeAsync(subject, client: null, status: null, type: AuthorizationTypes.AdHoc, CancellationToken.None);
        await tokens.RevokeBySubjectAsync(subject, CancellationToken.None);

        await audit.RecordAsync(new AuditRecord(AuditActions.UserSessionsEnded, AuditSubject.User(user.Id),
            Data: new Dictionary<string, string> { ["count"] = ended.ToString(CultureInfo.InvariantCulture), ["cause"] = cause }));
    }

    /// <summary>The earlier of its last use plus the unused limit, and its sign-in plus the maximum.</summary>
    internal static DateTimeOffset EndOf(Session session, Lifetimes lifetimes)
    {
        ArgumentNullException.ThrowIfNull(session);
        var (unused, atMost) = (session.LastSeenAt + lifetimes.SessionIdle, session.CreatedAt + lifetimes.SessionMax);
        return unused < atMost ? unused : atMost;
    }

    /// <summary><see cref="EndOf(Session, Lifetimes)"/> turned around, for a query: the sessions that end after <paramref name="now"/>.</summary>
    internal static SessionCutoffs CutoffsAt(DateTimeOffset now, Lifetimes lifetimes) => new(now - lifetimes.SessionIdle, now - lifetimes.SessionMax);

    internal static bool IsLive(Session session, SessionCutoffs cutoffs) =>
        session.LastSeenAt > cutoffs.UsedAfter && session.CreatedAt > cutoffs.OpenedAfter;

    internal static bool NeedsTouch(Session session, DateTimeOffset now) => now - session.LastSeenAt >= TouchInterval;
}
