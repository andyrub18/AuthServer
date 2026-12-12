using AuthServer.AspNetCore.Identity;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using OpenIddict.Server.AspNetCore;

namespace AuthServer.AspNetCore.Endpoints;

/// <summary><c>/connect/logout</c>: ends the user's session, then returns to the client.</summary>
internal static class EndSessionEndpoint
{
    public static async Task<IResult> HandleAsync(HttpContext context, AuthServerSignInManager signInManager)
    {
        await signInManager.SignOutAsync();

        // OpenIddict redirects to the client's post_logout_redirect_uri when it sent a valid one, and here otherwise.
        return Results.SignOut(
            new AuthenticationProperties { RedirectUri = context.Request.PathBase.Add(AuthServerDefaults.HomePath) },
            [OpenIddictServerAspNetCoreDefaults.AuthenticationScheme]);
    }
}
