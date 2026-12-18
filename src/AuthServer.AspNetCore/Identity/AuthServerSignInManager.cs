using System.Security.Claims;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;
using IdentitySignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// Identity's sign-in manager, signing users into the server's own cookie scheme instead of Identity's default one,
/// with a server-side session behind each cookie (ADR-0002).
/// </summary>
public sealed class AuthServerSignInManager : SignInManager<User>
{
    private readonly SessionService _sessions;
    private readonly AuditService _audit;

    public AuthServerSignInManager(
        UserManager<User> userManager,
        IHttpContextAccessor contextAccessor,
        IUserClaimsPrincipalFactory<User> claimsFactory,
        IOptions<IdentityOptions> optionsAccessor,
        ILogger<SignInManager<User>> logger,
        IAuthenticationSchemeProvider schemes,
        IUserConfirmation<User> confirmation,
        SessionService sessions,
        AuditService audit)
        : base(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
    {
        AuthenticationScheme = AuthServerDefaults.AuthenticationScheme;
        _sessions = sessions;
        _audit = audit;
    }

    /// <summary>
    /// Identity's sign-in with an email and a password, recording a failure for an unknown account too. Its event has no subject and
    /// nothing of what was typed (ADR-0006).
    /// </summary>
    public override async Task<IdentitySignInResult> PasswordSignInAsync(string userName, string password, bool isPersistent, bool lockoutOnFailure)
    {
        if (await UserManager.FindByNameAsync(userName) is { } user)
            return await PasswordSignInAsync(user, password, isPersistent, lockoutOnFailure);

        await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, Reason: AuditReasons.UnknownAccount, Actor: AuditActor.Anonymous));

        // Identity's own answer, so its sign-in metrics count the failure too.
        return await base.PasswordSignInAsync(userName, password, isPersistent, lockoutOnFailure);
    }

    /// <summary>
    /// Identity's sign-in with a password, recording why it failed. Identity refuses a disabled or unconfirmed account before it
    /// looks at the lockout or the password. For an unconfirmed account this then does both, as Identity does for the others, so
    /// guesses count toward the lockout: <c>NotAllowed</c> for an account that isn't disabled means the password was right.
    /// A disabled account's reason doesn't say whether it was.
    /// </summary>
    public override async Task<IdentitySignInResult> PasswordSignInAsync(User user, string password, bool isPersistent, bool lockoutOnFailure)
    {
        ArgumentNullException.ThrowIfNull(user);

        var wasLockedOut = await UserManager.IsLockedOutAsync(user);
        var result = await base.PasswordSignInAsync(user, password, isPersistent, lockoutOnFailure);
        if (result.Succeeded || result.RequiresTwoFactor)
            return result;

        if (result.IsNotAllowed && user.DisabledAt is null && !await UserManager.IsEmailConfirmedAsync(user))
            result = await CheckUnconfirmedAsync(user, password, wasLockedOut, lockoutOnFailure);

        var reason = result switch
        {
            { IsNotAllowed: true } => user.DisabledAt is null ? AuditReasons.EmailUnconfirmed : AuditReasons.Disabled,
            { IsLockedOut: true } when wasLockedOut => AuditReasons.LockedOut,
            _ => AuditReasons.WrongPassword,
        };
        // Nobody proved who they are, whoever the browser is signed in as.
        var subject = AuditSubject.User(user.Id);
        await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, subject, reason, Actor: AuditActor.Anonymous));

        // This attempt is the one that locked the account.
        if (result.IsLockedOut && !wasLockedOut)
            await _audit.RecordAsync(new AuditRecord(AuditActions.UserLockedOut, subject, Actor: AuditActor.Anonymous));

        return result;
    }

    // Identity's CheckPasswordSignInAsync after its pre-sign-in check, for an account refused only for its unconfirmed address:
    // the lockout first, then the password, counting a wrong one. It still never signs the account in. As in Identity, a count
    // that couldn't be saved (a concurrent attempt changed the user) answers Failed: a lost race confirms no password.
    private async Task<IdentitySignInResult> CheckUnconfirmedAsync(User user, string password, bool lockedOut, bool lockoutOnFailure)
    {
        if (lockedOut)
            return IdentitySignInResult.LockedOut;

        if (await UserManager.CheckPasswordAsync(user, password))
        {
            return (await UserManager.ResetAccessFailedCountAsync(user)).Succeeded
                ? IdentitySignInResult.NotAllowed
                : IdentitySignInResult.Failed;
        }

        if (lockoutOnFailure && UserManager.SupportsUserLockout)
        {
            if (!(await UserManager.AccessFailedAsync(user)).Succeeded)
                return IdentitySignInResult.Failed;
            if (await UserManager.IsLockedOutAsync(user))
                return IdentitySignInResult.LockedOut;
        }

        return IdentitySignInResult.Failed;
    }

    /// <summary>Whether the user may sign in now: not disabled, email confirmed and not locked out.</summary>
    public async Task<bool> IsAllowedAsync(User user) =>
        await CanSignInAsync(user) && !await UserManager.IsLockedOutAsync(user);

    /// <summary>A disabled user can't sign in, whatever else holds: Identity's checks run only for the others.</summary>
    public override async Task<bool> CanSignInAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return user.DisabledAt is null && await base.CanSignInAsync(user);
    }

    /// <summary>
    /// Every successful sign-in ends up here. It replaces the browser's current session, if any, with a new one, and puts the
    /// session's id (<c>sid</c>) and sign-in time (<c>auth_time</c>) into the cookie.
    /// </summary>
    public override async Task SignInWithClaimsAsync(User user, AuthenticationProperties? authenticationProperties, IEnumerable<Claim> additionalClaims)
    {
        await EndCurrentSessionAsync();

        var claims = additionalClaims.ToList();
        var methods = claims.Where(claim => claim.Type == Claims.AuthenticationMethodReference).Select(claim => claim.Value).ToList();
        var session = await _sessions.StartAsync(user, methods, Context.RequestAborted);

        claims.RemoveAll(claim => claim.Type is ServerSessions.SessionIdClaim or Claims.AuthenticationTime);
        claims.Add(new Claim(ServerSessions.SessionIdClaim, session.Id.ToString()));
        claims.Add(AuthenticationTime.CreateClaim(session.CreatedAt));

        // Recorded before the cookie is set: a sign-in that couldn't be recorded doesn't happen.
        _audit.Identify(AuditActor.User(user.Id));
        await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignedIn, AuditSubject.User(user.Id), Data: new Dictionary<string, string>
        {
            ["session_id"] = session.Id.ToString(),
            ["amr"] = string.Join(' ', methods),
        }));

        await base.SignInWithClaimsAsync(user, authenticationProperties, claims);
    }

    /// <summary>
    /// Issues this browser's cookie again after the user's security stamp changed in this request (a password change, ADR-0014), in
    /// the same session: its <c>sid</c>, sign-in time and methods stay, and the new stamp keeps it past the stamp check. Identity's
    /// own would open a new session, through <see cref="SignInWithClaimsAsync"/>. Does nothing unless the request's session cookie is
    /// <paramref name="user"/>'s and names a session.
    /// </summary>
    public override async Task RefreshSignInAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);

        var current = await Context.AuthenticateAsync(AuthenticationScheme);
        if (current is not { Succeeded: true, Principal: { } principal }
            || UserManager.GetUserId(principal) != user.Id.ToString()
            || ServerSessions.SessionId(principal) is null)
            return;

        var kept = principal.Claims
            .Where(claim => claim.Type is ServerSessions.SessionIdClaim or Claims.AuthenticationTime or Claims.AuthenticationMethodReference
                or ClaimTypes.AuthenticationMethod)
            .Select(claim => new Claim(claim.Type, claim.Value, claim.ValueType))
            .ToList();
        await base.SignInWithClaimsAsync(user, current.Properties, kept);
    }

    /// <summary>
    /// Ends the browser's session on the server, so a copy of its cookie stops working too, then deletes the cookie. Only the server's
    /// own: Identity's would also sign out of its external and two-factor schemes, which belong to the host app if they exist.
    /// </summary>
    public override async Task SignOutAsync()
    {
        if (await EndCurrentSessionAsync() is { } ended)
        {
            var userId = UserManager.GetUserId(ended.Principal);
            if (Guid.TryParse(userId, out var id))
            {
                _audit.Identify(AuditActor.User(id));
                await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignedOut, AuditSubject.User(id),
                    Data: new Dictionary<string, string> { ["session_id"] = ended.SessionId.ToString() }));
            }
        }

        await Context.SignOutAsync(AuthenticationScheme);
    }

    // Authenticates the cookie: never reached from inside the cookie's own validation, where that would wait on itself
    // (SessionStampValidator ends sessions without signing out through here). Returns the session it ended, if there was one.
    private async Task<(Guid SessionId, ClaimsPrincipal Principal)?> EndCurrentSessionAsync()
    {
        var current = await Context.AuthenticateAsync(AuthenticationScheme);
        if (current.Principal is not { } principal || ServerSessions.SessionId(principal) is not { } sessionId)
            return null;

        await _sessions.EndAsync(sessionId, Context.RequestAborted);
        return (sessionId, principal);
    }
}
