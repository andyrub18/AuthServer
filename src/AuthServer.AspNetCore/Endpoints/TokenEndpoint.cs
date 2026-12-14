using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Endpoints;

/// <summary>
/// <c>/connect/token</c>: exchanges an authorization code or a refresh token for new tokens, and gives service clients
/// their own access tokens (client credentials).
/// </summary>
internal static class TokenEndpoint
{
    public static async Task<IResult> HandleAsync(
        HttpContext context,
        UserManager<User> userManager,
        AuthServerSignInManager signInManager,
        IOpenIddictScopeManager scopeManager)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        if (request.IsClientCredentialsGrantType())
            return await ClientCredentialsAsync(request, scopeManager);

        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            throw new InvalidOperationException("The specified grant type is not supported.");

        // The principal stored in the code or refresh token: it carries the granted scopes, resources and authorization.
        var principal = (await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal
            ?? throw new InvalidOperationException("The token principal cannot be retrieved.");

        var user = await userManager.FindByIdAsync(principal.GetClaim(Claims.Subject) ?? string.Empty);
        if (user is null || !await signInManager.IsAllowedAsync(user))
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "The user is no longer allowed to sign in.");

        // A password change or "sign out everywhere" rotates the security stamp; tokens issued before it stop working.
        if (principal.GetClaim(UserClaims.SecurityStamp) != await userManager.GetSecurityStampAsync(user))
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "The token is no longer valid.");

        var identity = new ClaimsIdentity(principal.Claims, TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        await UserClaims.SetAsync(identity, user, userManager);
        identity.SetDestinations(ClaimDestinations.For);

        return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    // OpenIddict has authenticated the client with its secret and checked that it may use this grant and these scopes. No user is
    // involved: the token's subject is the client (RFC 9068), and it carries no profile.
    private static async Task<IResult> ClientCredentialsAsync(OpenIddictRequest request, IOpenIddictScopeManager scopeManager)
    {
        var scopes = request.GetScopes();
        if (scopes.Contains(Scopes.OpenId))
            return OpenIddictResults.Forbid(Errors.InvalidScope, "A service client asks for API scopes only.");

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, request.ClientId);
        identity.SetScopes(scopes);

        var resources = await scopeManager.ListResourcesAsync(scopes).ToListAsync();
        if (scopes.Any(AdminScopes.IsReserved))
            resources.Add(AdminScopes.Audience);
        identity.SetResources(resources);

        identity.SetDestinations(ClaimDestinations.For);
        return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }
}
