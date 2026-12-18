using System.Security.Claims;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Identity;

/// <summary>Ties the session cookie to its row in <c>auth.sessions</c> (ADR-0002).</summary>
internal static class ServerSessions
{
    /// <summary>OpenID Connect's session id claim (Front-Channel and Back-Channel Logout). OpenIddict 7 has no constant for it.</summary>
    public const string SessionIdClaim = "sid";

    /// <summary>The <c>sid</c> of a session cookie's principal, if it has one.</summary>
    public static Guid? SessionId(ClaimsPrincipal? principal) =>
        Guid.TryParse(principal?.FindFirst(SessionIdClaim)?.Value, out var id) ? id : null;

    /// <summary>
    /// Whether the cookie's session still exists on the server, belongs to the cookie's user, hasn't expired, and the cookie
    /// carries the user's current security stamp.
    /// </summary>
    public static async Task<bool> ValidateAsync(CookieValidatePrincipalContext context)
    {
        var services = context.HttpContext.RequestServices;
        var userManager = services.GetRequiredService<UserManager<User>>();
        if (context.Principal is not { } principal
            || SessionId(principal) is not { } sessionId
            || !Guid.TryParse(userManager.GetUserId(principal), out var userId))
            return false;

        var stamp = principal.FindFirst(userManager.Options.ClaimsIdentity.SecurityStampClaimType)?.Value;
        var sessions = services.GetRequiredService<SessionService>();
        return await sessions.ValidateAsync(sessionId, userId, stamp, context.HttpContext.RequestAborted) is not null;
    }
}
