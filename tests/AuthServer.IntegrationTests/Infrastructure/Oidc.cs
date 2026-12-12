using System.Buffers.Text;
using System.Net;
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

public sealed record TestClient(string ClientId, string RedirectUri, string PostLogoutRedirectUri, string? Secret);

public sealed record TokenSet(string AccessToken, string? IdentityToken, string? RefreshToken);

public sealed record Pkce(string Verifier, string Challenge)
{
    public static Pkce Create()
    {
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        return new Pkce(verifier, Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))));
    }
}

/// <summary>What a relying party does: send users to /connect/authorize, redeem codes, validate tokens.</summary>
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

        return QueryHelpers.AddQueryString("/connect/authorize", parameters);
    }

    /// <summary>Starts the flow, signs in on the login page it leads to, and returns the code sent to the client.</summary>
    public static async Task<string> SignInAndGetCodeAsync(TestBrowser browser, TestClient client, string scope, Pkce pkce, string email, string password)
    {
        var response = await browser.GetAsync(AuthorizeUrl(client, scope, pkce));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var loginUrl = PathOf(response.Headers.Location!);
        Assert.StartsWith("/Auth/Account/Login", loginUrl);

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

    public static Task<HttpResponseMessage> PostTokenRequestAsync(HttpClient http, TestClient client, params IEnumerable<(string Name, string Value)> fields)
    {
        var form = fields.Append((Name: "client_id", Value: client.ClientId));
        if (client.Secret is not null)
            form = form.Append((Name: "client_secret", Value: client.Secret));

        return http.PostAsync("/connect/token", new FormUrlEncodedContent(form.Select(field => KeyValuePair.Create(field.Name, field.Value))), Cancellation);
    }

    public static async Task<TokenSet> RedeemCodeAsync(HttpClient http, TestClient client, string code, Pkce pkce) =>
        await ReadTokensAsync(await PostTokenRequestAsync(http, client,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", client.RedirectUri), ("code_verifier", pkce.Verifier)));

    public static async Task<TokenSet> RefreshAsync(HttpClient http, TestClient client, string refreshToken) =>
        await ReadTokensAsync(await PostTokenRequestAsync(http, client, ("grant_type", "refresh_token"), ("refresh_token", refreshToken)));

    /// <summary>Validates a token the way any app would: issuer, audience and signature from the published discovery document.</summary>
    public static async Task<JsonWebToken> ValidateAsync(HttpClient http, string token, string audience)
    {
        var configuration = await OpenIdConnectConfigurationRetriever.GetAsync(
            "https://localhost/.well-known/openid-configuration", new HttpDocumentRetriever(http), Cancellation);

        var result = await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = configuration.Issuer,
            ValidAudience = audience,
            IssuerSigningKeys = configuration.SigningKeys,
        });

        Assert.True(result.IsValid, $"Token validation failed: {result.Exception?.Message}");
        return (JsonWebToken)result.SecurityToken;
    }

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
