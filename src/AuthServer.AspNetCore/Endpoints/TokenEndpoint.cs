using System.Security.Claims;
using AuthServer.AspNetCore.AdminApi;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Protocol;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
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
        IOpenIddictApplicationManager applicationManager,
        IOpenIddictAuthorizationManager authorizationManager,
        IOpenIddictScopeManager scopeManager,
        ITenantContext tenantContext,
        IOptions<LifetimeSettings> serverLifetimes,
        TimeProvider timeProvider)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        var lifetimes = Lifetimes.InEffect(tenantContext.Current, serverLifetimes.Value);

        if (request.IsClientCredentialsGrantType())
            return await ClientCredentialsAsync(context, request, applicationManager, scopeManager, lifetimes);

        if (!request.IsAuthorizationCodeGrantType() && !request.IsRefreshTokenGrantType())
            throw new InvalidOperationException("The specified grant type is not supported.");

        // The principal stored in the code or refresh token: it carries the granted scopes, resources and authorization.
        var principal = (await context.AuthenticateAsync(OpenIddictServerAspNetCoreDefaults.AuthenticationScheme)).Principal
            ?? throw new InvalidOperationException("The token principal cannot be retrieved.");

        var user = await userManager.FindByIdAsync(principal.GetClaim(Claims.Subject) ?? string.Empty);
        if (user is null || !await signInManager.IsAllowedAsync(user, principal))
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "The user is no longer allowed to sign in.");

        // A password change or "sign out everywhere" rotates the security stamp; tokens issued before it stop working.
        if (principal.GetClaim(UserClaims.SecurityStamp) != await userManager.GetSecurityStampAsync(user))
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "The token is no longer valid.");

        // A user who needs a second factor, by their tenant's requirement (ADR-0021) or their own (ADR-0028), gets no tokens from a
        // sign-in without one, such as those from before it was required.
        if (MfaRequirement.AppliesTo(tenantContext.Current, user) && !AuthenticationMethods.IncludeSecondFactor(principal))
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "A second factor is required: the user signs in again.");

        // The tenant's limits of now (ADR-0029), whatever they were when the token was issued.
        if (TokenLifetimes.For(principal, isRefresh: request.IsRefreshTokenGrantType(), lifetimes, timeProvider.GetUtcNow()) is not { } lasting)
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "The sign-in is too old, or was unused for too long: the user signs in again.");

        // An external-consent client's grants last only while the user's consent does: withdrawing it ends them (ADR-0005).
        var application = await applicationManager.FindByClientIdAsync(request.ClientId!, context.RequestAborted)
            ?? throw new InvalidOperationException("The client application cannot be found.");
        if (await applicationManager.GetConsentTypeAsync(application, context.RequestAborted) is ConsentTypes.External
            && !await ExternalConsent.IsRecordedAsync(authorizationManager, await userManager.GetUserIdAsync(user),
                (await applicationManager.GetIdAsync(application, context.RequestAborted))!, principal.GetScopes(), context.RequestAborted))
            return OpenIddictResults.Forbid(Errors.InvalidGrant, "The user's consent for this client was withdrawn.");

        var identity = new ClaimsIdentity(principal.Claims, TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        await UserClaims.SetAsync(identity, user, userManager);
        // Both each time: a refresh token carries what the one before it was given.
        identity.SetAccessTokenLifetime(lasting.AccessToken);
        identity.SetRefreshTokenLifetime(lasting.RefreshToken);
        identity.SetDestinations(ClaimDestinations.For);

        return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    // OpenIddict has authenticated the client with its secret and checked that it may use this grant and these scopes. No user is
    // involved: the token's subject is the client (RFC 9068), and it carries no profile.
    private static async Task<IResult> ClientCredentialsAsync(
        HttpContext context,
        OpenIddictRequest request,
        IOpenIddictApplicationManager applicationManager,
        IOpenIddictScopeManager scopeManager,
        Lifetimes lifetimes)
    {
        // ADR-0023: one budget with its admin API requests. Users' own token requests have no limit.
        if (!await context.RequestServices.GetRequiredService<RequestLimits>().MayServeClientAsync(request.ClientId!))
        {
            context.Response.Headers.CacheControl = "no-store";
            return Results.Json(
                new Dictionary<string, string>
                {
                    [Parameters.Error] = Errors.TemporarilyUnavailable,
                    [Parameters.ErrorDescription] = "This client sent too many requests. Retry-After says when to try again.",
                },
                AdminApiResults.Json, "application/json", StatusCodes.Status429TooManyRequests);
        }

        var scopes = request.GetScopes();
        if (scopes.Contains(Scopes.OpenId))
            return OpenIddictResults.Forbid(Errors.InvalidScope, "A service client asks for API scopes only.");

        // ADR-0032: a directory may have no field for a scope. RFC 6749 (3.3) allows a default: this one alone, for a client that holds it. OpenIddict
        // tells the client which scope it got, and never gives it the others it holds.
        if (scopes.IsEmpty && await applicationManager.FindByClientIdAsync(request.ClientId!, context.RequestAborted) is { } application
            && await applicationManager.HasPermissionAsync(
                application, Permissions.Prefixes.Scope + AdminScopes.ScimManage, context.RequestAborted))
            scopes = [AdminScopes.ScimManage];

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        identity.SetClaim(Claims.Subject, request.ClientId);
        identity.SetScopes(scopes);

        var resources = await scopeManager.ListResourcesAsync(scopes).ToListAsync();
        if (scopes.Any(AdminScopes.IsReserved))
            resources.Add(AdminScopes.Audience);
        identity.SetResources(resources);
        identity.SetAccessTokenLifetime(lifetimes.AccessToken);

        identity.SetDestinations(ClaimDestinations.For);
        return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }
}
