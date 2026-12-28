using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Audit;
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
        AuditService audit,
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
            || !await signInManager.IsAllowedAsync(user, session.Principal))
        {
            if (request.HasPromptValue(PromptValues.None))
                return OpenIddictResults.Forbid(Errors.LoginRequired, "The user is not signed in.");

            // prompt is dropped from the return URL; with prompt=login the user would otherwise loop back to the login page.
            var properties = new AuthenticationProperties { RedirectUri = await BuildReturnUrlAsync(context.Request, excluding: Parameters.Prompt) };
            properties.SetParameter(
                AuthServerDefaults.FreshSignIn, request.HasPromptValue(PromptValues.Login) || request.MaxAge is not null);
            return Results.Challenge(properties, [AuthServerDefaults.AuthenticationScheme]);
        }

        var application = await applicationManager.FindByClientIdAsync(request.ClientId!)
            ?? throw new InvalidOperationException("The client application cannot be found.");
        var applicationId = await applicationManager.GetIdAsync(application)
            ?? throw new InvalidOperationException("The client application has no identifier.");
        var userId = await userManager.GetUserIdAsync(user);

        // Consent: implied for the clients AuthServer creates (implicit). An external-consent client needs the user's consent recorded
        // outside sign-in (ExternalConsent).
        var consentType = await applicationManager.GetConsentTypeAsync(application, context.RequestAborted);
        if (consentType is not (ConsentTypes.Implicit or ConsentTypes.External))
            return OpenIddictResults.Forbid(Errors.ConsentRequired, "Interactive consent is not supported yet.");
        if (consentType is ConsentTypes.External
            && !await ExternalConsent.IsRecordedAsync(authorizationManager, userId, applicationId, request.GetScopes(), context.RequestAborted))
            return OpenIddictResults.Forbid(Errors.ConsentRequired, "The user is not allowed to access this client application.");

        var identity = new ClaimsIdentity(TokenValidationParameters.DefaultAuthenticationType, Claims.Name, Claims.Role);
        await UserClaims.SetAsync(identity, user, userManager);
        if (authenticationTime is { } time)
            identity.AddClaim(AuthenticationTime.CreateClaim(time));
        AuthenticationMethods.SetOn(identity, AuthenticationMethods.Of(session.Principal));
        var sessionId = ServerSessions.SessionId(session.Principal);
        if (sessionId is not null)
            identity.SetClaim(ServerSessions.SessionIdClaim, sessionId.Value.ToString());

        identity.SetScopes(request.GetScopes());
        identity.SetResources(await scopeManager.ListResourcesAsync(identity.GetScopes()).ToListAsync());

        // No authorization id: OpenIddict gives this sign-in's code an ad-hoc authorization of its own, which its refresh tokens
        // inherit. So each sign-in is one grant, and revoking its refresh token ends that grant only, not the user's other devices (ADR-0005).
        identity.SetDestinations(ClaimDestinations.For);

        // A sign-in to the app (ADR-0006), recorded before its code is issued. The session id ties it to the user's sign-in.
        var data = new Dictionary<string, string> { ["scopes"] = string.Join(' ', identity.GetScopes()) };
        if (sessionId is not null)
            data["session_id"] = sessionId.Value.ToString();
        audit.Identify(AuditActor.User(user.Id));
        await audit.RecordAsync(new AuditRecord(AuditActions.AuthorizationGranted, AuditSubject.User(user.Id), ClientId: request.ClientId, Data: data));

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
