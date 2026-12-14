using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using Microsoft.AspNetCore;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Endpoints;

/// <summary><c>/connect/authorize</c>: signs the user in if needed, then issues an authorization code.</summary>
internal static class AuthorizationEndpoint
{
    public static async Task<IResult> HandleAsync(
        HttpContext context,
        UserManager<User> userManager,
        AuthServerSignInManager signInManager,
        IOpenIddictApplicationManager applicationManager,
        IOpenIddictAuthorizationManager authorizationManager,
        IOpenIddictScopeManager scopeManager,
        TimeProvider timeProvider)
    {
        var request = context.GetOpenIddictServerRequest()
            ?? throw new InvalidOperationException("The OpenID Connect request cannot be retrieved.");

        // The admin API's scopes are for service clients, never for a user's token. Client permissions refuse them already;
        // this holds even if a client's permissions were edited by hand.
        if (request.GetScopes().Any(AdminScopes.IsReserved))
            return OpenIddictResults.Forbid(Errors.InvalidScope, "The admin API's scopes are for service clients only.");

        var session = await context.AuthenticateAsync(AuthServerDefaults.AuthenticationScheme);
        var user = session.Succeeded ? await userManager.GetUserAsync(session.Principal) : null;
        var authenticationTime = AuthenticationTime.Get(session.Principal);

        if (user is null
            || request.HasPromptValue(PromptValues.Login)
            || AuthenticationTime.IsTooOld(authenticationTime, request.MaxAge, timeProvider.GetUtcNow())
            || !await signInManager.IsAllowedAsync(user))
        {
            if (request.HasPromptValue(PromptValues.None))
                return OpenIddictResults.Forbid(Errors.LoginRequired, "The user is not signed in.");

            // prompt is dropped from the return URL; with prompt=login the user would otherwise loop back to the login page.
            return Results.Challenge(
                new AuthenticationProperties { RedirectUri = await BuildReturnUrlAsync(context.Request, excluding: Parameters.Prompt) },
                [AuthServerDefaults.AuthenticationScheme]);
        }

        var application = await applicationManager.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The client application cannot be found.");
        var applicationId = await applicationManager.GetIdAsync(application)
            ?? throw new InvalidOperationException("The client application has no identifier.");
        var userId = await userManager.GetUserIdAsync(user);

        var authorizations = await authorizationManager.FindAsync(
            subject: userId,
            client: applicationId,
            status: Statuses.Valid,
            type: AuthorizationTypes.Permanent,
            scopes: request.GetScopes()).ToListAsync();

        switch (await applicationManager.GetConsentTypeAsync(application))
        {
            case ConsentTypes.Implicit:
            case ConsentTypes.External when authorizations.Count > 0:
                break;

            case ConsentTypes.External:
                return OpenIddictResults.Forbid(Errors.ConsentRequired, "The user is not allowed to access this client application.");

            default:
                return OpenIddictResults.Forbid(Errors.ConsentRequired, "Interactive consent is not supported yet.");
        }

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        await UserClaims.SetAsync(identity, user, userManager);
        if (authenticationTime is { } time)
            identity.AddClaim(AuthenticationTime.CreateClaim(time));
        if (ServerSessions.SessionId(session.Principal) is { } sessionId)
            identity.SetClaim(ServerSessions.SessionIdClaim, sessionId.ToString());

        identity.SetScopes(request.GetScopes());
        identity.SetResources(await scopeManager.ListResourcesAsync(identity.GetScopes()).ToListAsync());

        // First-party clients: consent is implied, and recorded as a permanent authorization.
        var authorization = authorizations.LastOrDefault()
            ?? await authorizationManager.CreateAsync(identity, userId, applicationId, AuthorizationTypes.Permanent, identity.GetScopes());
        identity.SetAuthorizationId(await authorizationManager.GetIdAsync(authorization));

        identity.SetDestinations(ClaimDestinations.For);

        return Results.SignIn(new ClaimsPrincipal(identity), properties: null, OpenIddictServerAspNetCoreDefaults.AuthenticationScheme);
    }

    private static async Task<string> BuildReturnUrlAsync(HttpRequest request, string excluding)
    {
        IEnumerable<KeyValuePair<string, StringValues>> parameters = request.HasFormContentType
            ? await request.ReadFormAsync()
            : request.Query;

        return request.PathBase + request.Path + QueryString.Create(parameters.Where(parameter => parameter.Key != excluding));
    }
}
