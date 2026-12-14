using System.Buffers.Text;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Primitives;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace AuthServer.IntegrationTests.Infrastructure;

public sealed record TestClient(TestTenant Tenant, string ClientId, string RedirectUri, string PostLogoutRedirectUri, string? Secret);

public sealed record TokenSet(string AccessToken, string? IdentityToken, string? RefreshToken);

public sealed record Pkce(string Verifier, string Challenge)
{
    public static Pkce Create()
    {
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        return new Pkce(verifier, Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }
}

/// <summary>What a relying party does: send users to the tenant's /connect/authorize, redeem codes, validate tokens.</summary>
public static class Oidc
{
    public const string Nonce = "nonce-123";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static string AuthorizeUrl(TestClient client, string scope, Pkce pkce, string? prompt = null)
    {
        var parameters = new Dictionary<string, string?>
        {
            ["response_type"] = "code",
            ["client_id"] = client.ClientId,
            ["redirect_uri"] = client.RedirectUri,
            ["scope"] = scope,
            ["state"] = "state-123",
            ["nonce"] = Nonce,
            ["code_challenge"] = pkce.Challenge,
            ["code_challenge_method"] = "S256",
        };
        if (prompt is not null)
            parameters["prompt"] = prompt;

        return QueryHelpers.AddQueryString(client.Tenant.Url("connect/authorize"), parameters);
    }

    /// <summary>Starts the flow, signs in on the login page it leads to, and returns the code sent to the client.</summary>
    public static async Task<string> SignInAndGetCodeAsync(TestBrowser browser, TestClient client, string scope, Pkce pkce, string email, string password)
    {
        var response = await browser.GetAsync(AuthorizeUrl(client, scope, pkce));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var loginUrl = PathOf(response.Headers.Location!);
        Assert.StartsWith(client.Tenant.Url("Auth/Account/Login"), loginUrl);

        response = await browser.SubmitFormAsync(loginUrl, ("Input.Email", email), ("Input.Password", password));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);

        response = await browser.GetAsync(PathOf(response.Headers.Location!));
        return CodeFrom(response, client);
    }

    /// <summary>The parameters the server sent back to the client's redirect URI.</summary>
    public static Dictionary<string, StringValues> RedirectParameters(HttpResponseMessage response, TestClient client)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var location = response.Headers.Location!;
        Assert.Equal(client.RedirectUri, location.GetLeftPart(UriPartial.Path));
        return QueryHelpers.ParseQuery(location.Query);
    }

    public static string CodeFrom(HttpResponseMessage response, TestClient client)
    {
        var parameters = RedirectParameters(response, client);
        Assert.False(parameters.ContainsKey("error"), $"Authorization failed: {parameters.GetValueOrDefault("error")} {parameters.GetValueOrDefault("error_description")}");
        return parameters["code"].ToString();
    }

    public static Task<HttpResponseMessage> PostTokenRequestAsync(HttpClient http, TestClient client, params IEnumerable<(string Name, string Value)> fields) =>
        PostAsClientAsync(http, client, "connect/token", fields);

    /// <summary>Posts a form to one of the tenant's endpoints as <paramref name="client"/>: its id, and its secret when it has one.</summary>
    public static Task<HttpResponseMessage> PostAsClientAsync(
        HttpClient http, TestClient client, string endpoint, params IEnumerable<(string Name, string Value)> fields)
    {
        var form = fields.Append((Name: "client_id", Value: client.ClientId));
        if (client.Secret is not null)
            form = form.Append((Name: "client_secret", Value: client.Secret));

        return http.PostAsync(client.Tenant.Url(endpoint), new FormUrlEncodedContent(form.Select(field => KeyValuePair.Create(field.Name, field.Value))), Cancellation);
    }

    /// <summary>Revokes <paramref name="token"/> as <paramref name="client"/> (RFC 7009).</summary>
    public static Task<HttpResponseMessage> RevokeAsync(HttpClient http, TestClient client, string token) =>
        PostAsClientAsync(http, client, "connect/revoke", ("token", token));

    /// <summary>What the introspection endpoint says of <paramref name="token"/> to <paramref name="api"/> (RFC 7662).</summary>
    public static async Task<JsonElement> IntrospectAsync(HttpClient http, TestClient api, string token)
    {
        using var response = await PostAsClientAsync(http, api, "connect/introspect", ("token", token));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return document.RootElement.Clone();
    }

    public static async Task<TokenSet> RedeemCodeAsync(HttpClient http, TestClient client, string code, Pkce pkce) =>
        await ReadTokensAsync(await PostTokenRequestAsync(http, client,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", client.RedirectUri), ("code_verifier", pkce.Verifier)));

    public static async Task<TokenSet> RefreshAsync(HttpClient http, TestClient client, string refreshToken) =>
        await ReadTokensAsync(await PostTokenRequestAsync(http, client, ("grant_type", "refresh_token"), ("refresh_token", refreshToken)));

    /// <summary>A service client's own access token, through the client credentials grant.</summary>
    public static async Task<string> ClientCredentialsAsync(HttpClient http, TestClient client, string? scope) =>
        (await ReadTokensAsync(await PostTokenRequestAsync(http, client,
            scope is null ? [("grant_type", "client_credentials")] : [("grant_type", "client_credentials"), ("scope", scope)]))).AccessToken;

    /// <summary>The status of a userinfo call with <paramref name="accessToken"/>: the server checks the token's entry, so a revoked one fails.</summary>
    public static async Task<HttpStatusCode> UserInfoStatusAsync(HttpClient http, TestTenant tenant, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, tenant.Url("connect/userinfo"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await http.SendAsync(request, Cancellation);
        return response.StatusCode;
    }

    /// <summary>Validates a token the way an app configured for <paramref name="tenant"/> would: issuer, audience and signature from its discovery document.</summary>
    public static async Task<JsonWebToken> ValidateAsync(HttpClient http, TestTenant tenant, string token, string audience)
    {
        var result = await TryValidateAsync(http, tenant, token, audience);
        Assert.True(result.IsValid, $"Token validation failed: {result.Exception?.Message}");
        return (JsonWebToken)result.SecurityToken;
    }

    public static async Task<TokenValidationResult> TryValidateAsync(HttpClient http, TestTenant tenant, string token, string audience)
    {
        var configuration = await DiscoverAsync(http, tenant);

        return await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = configuration.Issuer,
            ValidAudience = audience,
            IssuerSigningKeys = configuration.SigningKeys,
        });
    }

    public static Task<OpenIdConnectConfiguration> DiscoverAsync(HttpClient http, TestTenant tenant) =>
        OpenIdConnectConfigurationRetriever.GetAsync(
            $"https://localhost{tenant.Url(".well-known/openid-configuration")}", new HttpDocumentRetriever(http), Cancellation);

    public static string PathOf(Uri location) => location.IsAbsoluteUri ? location.PathAndQuery : location.OriginalString;

    private static async Task<TokenSet> ReadTokensAsync(HttpResponseMessage response)
    {
        var body = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.True(response.IsSuccessStatusCode, $"Token request failed ({(int)response.StatusCode}): {body}");

        using var json = JsonDocument.Parse(body);
        var root = json.RootElement;
        return new TokenSet(
            root.GetProperty("access_token").GetString()!,
            root.TryGetProperty("id_token", out var idToken) ? idToken.GetString() : null,
            root.TryGetProperty("refresh_token", out var refreshToken) ? refreshToken.GetString() : null);
    }
}
