using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Endpoints;

/// <summary><c>/connect/userinfo</c>: the user's claims for the scopes the access token carries.</summary>
internal static class UserInfoEndpoint
{
    public static async Task<IResult> HandleAsync(HttpContext context, UserManager<User> userManager)
    {
        var principal = (await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal;

        // A user's subject is their id. A service client's token has its client id there, and no user behind it.
        var user = Guid.TryParse(principal?.GetClaim(Claims.Subject), out var userId)
            ? await userManager.FindByIdAsync(userId.ToString())
            : null;

        if (principal is null || user is null)
            return OpenIddictResults.Challenge(Errors.InvalidToken, "The access token is no longer valid.");

        var claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            [Claims.Subject] = await userManager.GetUserIdAsync(user),
        };

        if (principal.HasScope(Scopes.Email) && user.Email is { } email)
        {
            claims[Claims.Email] = email;
            claims[Claims.EmailVerified] = user.EmailConfirmed;
        }

        if (principal.HasScope(Scopes.Profile))
        {
            AddIfPresent(Claims.Name, string.IsNullOrEmpty(user.FullName) ? user.Email : user.FullName);
            AddIfPresent(Claims.GivenName, user.FirstName);
            AddIfPresent(Claims.FamilyName, user.LastName);
            AddIfPresent(Claims.PreferredUsername, user.UserName);
        }

        return Results.Ok(claims);

        void AddIfPresent(string type, string? value)
        {
            if (!string.IsNullOrEmpty(value))
                claims[type] = value;
        }
    }
}
