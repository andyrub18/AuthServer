using System.Security.Claims;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Identity;

/// <summary>Ties the session cookie to its row in <c>auth.sessions</c> (ADR-0002).</summary>
internal static class ServerSessions
{
    /// <summary>OpenID Connect's session id claim (Front-Channel and Back-Channel Logout). OpenIddict 7 has no constant for it.</summary>
    public const string SessionIdClaim = "sid";

    private static readonly object SignedInKey = new();

    /// <summary>The <c>sid</c> of a session cookie's principal, if it has one.</summary>
    public static Guid? SessionId(ClaimsPrincipal? principal) =>
        Guid.TryParse(principal?.FindFirst(SessionIdClaim)?.Value, out var id) ? id : null;

    /// <summary>
    /// Whether the request's user is the session's: on a page whose policy asks for one, or once the request itself signed them in.
    /// On a page anyone may open it isn't, even for a browser that has a session: the user there is nobody, or the host app's, whose
    /// claims can look like a session's.
    /// </summary>
    public static bool HasAuthenticated(HttpContext context) =>
        (context.Features.Get<IAuthenticateResultFeature>()?.AuthenticateResult is { Succeeded: true } result
            && result.Ticket.AuthenticationScheme == AuthServerDefaults.AuthenticationScheme)
        || (context.Items.TryGetValue(SignedInKey, out var signedIn) && ReferenceEquals(signedIn, context.User));

    /// <summary>
    /// Says that the request's user is now the session's: Identity's sign-in manager has just issued the cookie and put its principal
    /// in <see cref="HttpContext.User"/>, which no authentication result tells.
    /// </summary>
    public static void HasSignedIn(HttpContext context) => context.Items[SignedInKey] = context.User;

    /// <summary>
    /// The cookie's session, if it still exists on the server, belongs to the cookie's user, hasn't expired, and the cookie carries
    /// the user's current security stamp; null otherwise.
    /// </summary>
    public static async Task<SessionWithUser?> ValidateAsync(CookieValidatePrincipalContext context)
    {
        var services = context.HttpContext.RequestServices;
        var userManager = services.GetRequiredService<UserManager<User>>();
        if (context.Principal is not { } principal
            || SessionId(principal) is not { } sessionId
            || !Guid.TryParse(userManager.GetUserId(principal), out var userId))
            return null;

        var stamp = principal.FindFirst(userManager.Options.ClaimsIdentity.SecurityStampClaimType)?.Value;
        var sessions = services.GetRequiredService<SessionService>();
        return await sessions.ValidateAsync(sessionId, userId, stamp, context.HttpContext.RequestAborted);
    }
}
