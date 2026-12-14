using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// Identity's security stamp check, for the server's session cookie only. Every <see cref="SecurityStampValidatorOptions.ValidationInterval"/>
/// it compares the cookie's stamp with the user's and refreshes the cookie's claims. When the stamp changed (a password or email change,
/// "sign out everywhere"), it ends the server-side session and this cookie, and nothing else: Identity's own validator would also sign out
/// of its two-factor and external schemes, which belong to the host app if they exist at all.
/// </summary>
/// <remarks>
/// Resolved by its own type, with options named after the session scheme, so a host app's own Identity setup is neither used nor changed.
/// </remarks>
internal sealed class SessionStampValidator(
    IOptionsMonitor<SecurityStampValidatorOptions> options,
    AuthServerSignInManager signInManager,
    ILoggerFactory loggerFactory,
    SessionService sessions)
    : SecurityStampValidator<User>(
        Microsoft.Extensions.Options.Options.Create(options.Get(AuthServerDefaults.AuthenticationScheme)), signInManager, loggerFactory)
{
    public override async Task ValidateAsync(CookieValidatePrincipalContext context)
    {
        if (context.Properties.IssuedUtc is { } issuedUtc && TimeProvider.GetUtcNow() - issuedUtc <= Options.ValidationInterval)
            return;

        if (await VerifySecurityStamp(context.Principal) is { } user)
        {
            await SecurityStampVerified(user, context);
            return;
        }

        if (ServerSessions.SessionId(context.Principal) is { } sessionId)
            await sessions.EndAsync(sessionId, context.HttpContext.RequestAborted);
        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(AuthServerDefaults.AuthenticationScheme);
    }
}
