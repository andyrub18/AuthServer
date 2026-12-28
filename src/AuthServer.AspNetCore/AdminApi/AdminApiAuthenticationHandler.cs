using System.Security.Claims;
using System.Text.Encodings.Web;
using AuthServer.AspNetCore.Scim;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using OpenIddict.Server.AspNetCore;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// The admin API's bearer tokens (ADR-0004): access tokens this tenant issued to a service client for the admin API's audience.
/// OpenIddict validates them, with the tenant's own keys and issuer, and checks their entry in the token store, so a revoked
/// token or a deleted client's stops working. Only the Authorization header is read: never a cookie, a query string or a form.
/// The SCIM endpoint's tokens are checked here too (ADR-0032), and refused there in SCIM's words.
/// </summary>
internal sealed class AdminApiAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    ILoggerFactory logger,
    UrlEncoder encoder,
    IOpenIddictServerDispatcher dispatcher)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    private const string BearerPrefix = "Bearer ";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!TenantRequired.HasTenant(Context))
            return AuthenticateResult.NoResult();

        string? header = Request.Headers.Authorization;
        if (header is null || !header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase))
            return AuthenticateResult.NoResult();

        var token = header[BearerPrefix.Length..].Trim();
        if (token.Length == 0)
            return AuthenticateResult.NoResult();

        // OpenIddict's ASP.NET Core handler made this request's transaction through the tenant's server options (ADR-0001): its keys,
        // and the issuer taken from the request. OpenIddict's validation package can't be used: it copies one set of keys at startup.
        var transaction = Context.Features.Get<OpenIddictServerAspNetCoreFeature>()?.Transaction;
        if (transaction is null)
            return AuthenticateResult.Fail("The server's request transaction is missing: call UseAuthentication() before the admin API.");

        var validation = new OpenIddictServerEvents.ValidateTokenContext(transaction) { Token = token };
        validation.ValidTokenTypes.Add(TokenTypeIdentifiers.AccessToken);
        validation.ValidAudiences.Add(AdminScopes.Audience);
        await dispatcher.DispatchAsync(validation);

        // The token itself is never logged: only OpenIddict's error code.
        if (validation.IsRejected || validation.Principal is not { } principal)
            return AuthenticateResult.Fail($"The access token was refused ({validation.Error ?? Errors.InvalidToken}).");

        // A user's token never reaches here: the admin API's audience goes only to client credentials tokens. This holds if it ever did.
        var client = principal.GetClaim(Claims.ClientId) ?? principal.GetPresenters().FirstOrDefault();
        if (client is null || principal.GetClaim(Claims.Subject) != client)
            return AuthenticateResult.Fail("The access token was not issued to a service client.");

        var identity = new ClaimsIdentity(principal.Claims, Scheme.Name, Claims.Subject, Claims.Role);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), Scheme.Name));
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties)
    {
        if (!TenantRequired.HasTenant(Context))
        {
            Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        var result = await HandleAuthenticateOnceSafeAsync();
        // Every answer of the admin API, refusals included (ADR-0007): the endpoints' own filter never runs for these.
        Response.Headers.CacheControl = "no-store";
        Response.Headers.Append(HeaderNames.WWWAuthenticate, result.Failure is null ? "Bearer" : "Bearer error=\"invalid_token\"");
        await (ScimEndpointMetadata.IsOn(Context)
            ? ScimResults.Error(StatusCodes.Status401Unauthorized, "A valid bearer access token from this tenant is required.")
            : AdminApiResults.Problem(StatusCodes.Status401Unauthorized, "unauthorized", "A valid bearer access token for the admin API is required."))
            .ExecuteAsync(Context);
    }

    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties)
    {
        if (!TenantRequired.HasTenant(Context))
        {
            Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        Response.Headers.CacheControl = "no-store";
        Response.Headers.Append(HeaderNames.WWWAuthenticate, "Bearer error=\"insufficient_scope\"");
        await (ScimEndpointMetadata.IsOn(Context)
            ? ScimResults.Error(StatusCodes.Status403Forbidden, $"The access token lacks the scope {AdminScopes.ScimManage}.")
            : AdminApiResults.Problem(StatusCodes.Status403Forbidden, "insufficient_scope", "The access token lacks the scope this operation needs."))
            .ExecuteAsync(Context);
    }
}
