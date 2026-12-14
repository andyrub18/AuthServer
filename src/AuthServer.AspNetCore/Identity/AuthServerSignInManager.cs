using System.Security.Claims;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// Identity's sign-in manager, signing users into the server's own cookie scheme instead of Identity's default one,
/// with a server-side session behind each cookie (ADR-0002).
/// </summary>
public sealed class AuthServerSignInManager : SignInManager<User>
{
    private readonly SessionService _sessions;

    public AuthServerSignInManager(
        UserManager<User> userManager,
        IHttpContextAccessor contextAccessor,
        IUserClaimsPrincipalFactory<User> claimsFactory,
        IOptions<IdentityOptions> optionsAccessor,
        ILogger<SignInManager<User>> logger,
        IAuthenticationSchemeProvider schemes,
        IUserConfirmation<User> confirmation,
        SessionService sessions)
        : base(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
    {
        AuthenticationScheme = AuthServerDefaults.AuthenticationScheme;
        _sessions = sessions;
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
        var methods = claims.Where(claim => claim.Type == Claims.AuthenticationMethodReference).Select(claim => claim.Value);
        var session = await _sessions.StartAsync(user, methods, Context.RequestAborted);

        claims.RemoveAll(claim => claim.Type is ServerSessions.SessionIdClaim or Claims.AuthenticationTime);
        claims.Add(new Claim(ServerSessions.SessionIdClaim, session.Id.ToString()));
        claims.Add(AuthenticationTime.CreateClaim(session.CreatedAt));

        await base.SignInWithClaimsAsync(user, authenticationProperties, claims);
    }

    /// <summary>
    /// Ends the browser's session on the server, so a copy of its cookie stops working too, then deletes the cookie. Only the server's
    /// own: Identity's would also sign out of its external and two-factor schemes, which belong to the host app if they exist.
    /// </summary>
    public override async Task SignOutAsync()
    {
        await EndCurrentSessionAsync();
        await Context.SignOutAsync(AuthenticationScheme);
    }

    // Authenticates the cookie: never reached from inside the cookie's own validation, where that would wait on itself
    // (SessionStampValidator ends sessions without signing out through here).
    private async Task EndCurrentSessionAsync()
    {
        var current = await Context.AuthenticateAsync(AuthenticationScheme);
        if (ServerSessions.SessionId(current.Principal) is { } sessionId)
            await _sessions.EndAsync(sessionId, Context.RequestAborted);
    }
}
