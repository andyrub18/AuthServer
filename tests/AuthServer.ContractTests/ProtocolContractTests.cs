using System.Net;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;

namespace AuthServer.ContractTests;

/// <summary>
/// The protocol as a product's back end and APIs use it: discovery, keys, client credentials, revocation and introspection. Tokens
/// are checked the way an API checks them, from the discovery document and JWKS, never decoded by hand.
/// </summary>
public sealed class ProtocolContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task The_tenant_s_discovery_document_names_its_issuer_and_endpoints()
    {
        var issuer = server.Issuer();

        var document = await GetJsonAsync(server.Url(".well-known/openid-configuration"));

        Assert.Equal(issuer, document.GetProperty("issuer").GetString());
        foreach (var endpoint in new[]
        {
            "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "end_session_endpoint", "revocation_endpoint",
            "introspection_endpoint", "jwks_uri",
        })
            Assert.StartsWith($"{issuer}/", document.GetProperty(endpoint).GetString());

        Assert.Superset(new HashSet<string> { "authorization_code", "refresh_token", "client_credentials" }, Strings(document, "grant_types_supported"));
        Assert.Contains("code", Strings(document, "response_types_supported"));
        Assert.Contains("S256", Strings(document, "code_challenge_methods_supported"));
        Assert.Superset(new HashSet<string> { "openid", "profile", "email", "offline_access" }, Strings(document, "scopes_supported"));
    }

    [Fact]
    public async Task The_tenant_publishes_its_signing_keys()
    {
        var configuration = await DiscoverAsync();

        Assert.NotEmpty(configuration.SigningKeys);
        Assert.All(configuration.JsonWebKeySet.Keys, key => Assert.False(key.HasPrivateKey));
    }

    [Fact]
    public async Task A_service_client_gets_a_signed_token_for_the_admin_api()
    {
        var token = await _consumer.TokenAsync(server.Client, Consumer.UsersManage);

        var jwt = await ValidateAsync(token, Consumer.AdminAudience);

        Assert.Equal(server.Client.ClientId, jwt.Subject);
        Assert.Contains(Consumer.UsersManage, ScopesOf(jwt));
    }

    [Fact]
    public async Task A_token_of_this_tenant_is_not_valid_for_another()
    {
        var token = await _consumer.TokenAsync(server.Client, Consumer.UsersManage);

        var result = await TryValidateAsync(token, Consumer.AdminAudience, ContractServer.SystemTenant);

        Assert.False(result.IsValid);
    }

    [Fact]
    public async Task A_wrong_secret_is_refused_as_an_invalid_client()
    {
        using var response = await _consumer.ClientCredentialsAsync(server.Client with { Secret = "not-its-secret" }, Consumer.UsersManage);

        Assert.True(response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized, $"Got {(int)response.StatusCode}.");
        Assert.Equal("invalid_client", await Consumer.OAuthErrorAsync(response));
    }

    [Fact]
    public async Task An_unknown_scope_is_refused()
    {
        using var response = await _consumer.ClientCredentialsAsync(server.Client, Consumer.Unique("unknown-scope"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("invalid_scope", await Consumer.OAuthErrorAsync(response));
    }

    [Fact]
    public async Task An_api_introspects_a_service_token_for_it_until_the_service_revokes_it()
    {
        await using var cleanup = _consumer.Cleanup();
        var (api, service, scope) = await CreateApiAndServiceAsync(cleanup);
        var token = await _consumer.TokenAsync(service, scope);

        var jwt = await ValidateAsync(token, scope);
        var before = await IntrospectAsync(api, token);
        using var revoked = await _consumer.PostAsClientAsync("connect/revoke", service, null, ("token", token));
        var after = await IntrospectAsync(api, token);

        Assert.Equal(service.ClientId, jwt.Subject);
        Assert.True(before.GetProperty("active").GetBoolean());
        Assert.Equal(service.ClientId, before.GetProperty("client_id").GetString());
        Assert.Contains(scope, AudiencesOf(before));
        Assert.Contains(scope, before.GetProperty("scope").GetString()!.Split(' '));
        Assert.Equal(HttpStatusCode.OK, revoked.StatusCode);
        Assert.False(after.GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task An_api_learns_nothing_of_a_token_for_another_api()
    {
        await using var cleanup = _consumer.Cleanup();
        var (_, service, scope) = await CreateApiAndServiceAsync(cleanup);
        var (otherApi, _, _) = await CreateApiAndServiceAsync(cleanup);
        var token = await _consumer.TokenAsync(service, scope);

        var answer = await IntrospectAsync(otherApi, token);

        Assert.False(answer.GetProperty("active").GetBoolean());
        Assert.Single(answer.EnumerateObject());
    }

    [Fact]
    public async Task An_api_proves_who_it_is_with_its_secret()
    {
        await using var cleanup = _consumer.Cleanup();
        var (api, service, scope) = await CreateApiAndServiceAsync(cleanup);
        var token = await _consumer.TokenAsync(service, scope);

        using var response = await _consumer.PostAsClientAsync("connect/introspect", api with { Secret = "not-its-secret" }, null, ("token", token));

        Assert.Equal("invalid_client", await Consumer.OAuthErrorAsync(response));
    }

    /// <summary>
    /// What a product sets up for one of its APIs, through the admin API: an API scope, the API's client (named after the scope, its
    /// audience) to introspect with, and a service client allowed the scope.
    /// </summary>
    private async Task<(ContractCredentials Api, ContractCredentials Service, string Scope)> CreateApiAndServiceAsync(Consumer.Leftovers cleanup)
    {
        var scope = Consumer.Unique("contract-api");
        using var createdScope = await _consumer.AdminAsync(HttpMethod.Post, "scopes", new { name = scope, displayName = "Contract API" });
        await cleanup.CreatedAsync(createdScope, "scopes");

        var api = await CreateClientAsync(cleanup, new { clientId = scope, displayName = "Contract API", type = "api" });
        var service = await CreateClientAsync(cleanup,
            new { clientId = Consumer.Unique("contract-service"), displayName = "Contract service", type = "service", scopes = new[] { scope } });
        return (api, service, scope);
    }

    private async Task<ContractCredentials> CreateClientAsync(Consumer.Leftovers cleanup, object request)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "clients", request);
        var client = await cleanup.CreatedAsync(response, "clients");
        return new ContractCredentials(client.GetProperty("clientId").GetString()!, client.GetProperty("clientSecret").GetString()!);
    }

    private async Task<JsonElement> IntrospectAsync(ContractCredentials api, string token)
    {
        using var response = await _consumer.PostAsClientAsync("connect/introspect", api, null, ("token", token));
        return await Consumer.JsonAsync(response, HttpStatusCode.OK);
    }

    private async Task<JsonWebToken> ValidateAsync(string token, string audience)
    {
        var result = await TryValidateAsync(token, audience);
        Assert.True(result.IsValid, $"The token isn't valid: {result.Exception?.Message}");
        return (JsonWebToken)result.SecurityToken;
    }

    private async Task<TokenValidationResult> TryValidateAsync(string token, string audience, string? tenant = null)
    {
        var configuration = await DiscoverAsync(tenant);
        return await new JsonWebTokenHandler().ValidateTokenAsync(token, new TokenValidationParameters
        {
            ValidIssuer = configuration.Issuer,
            ValidAudience = audience,
            IssuerSigningKeys = configuration.SigningKeys,
        });
    }

    private Task<OpenIdConnectConfiguration> DiscoverAsync(string? tenant = null) =>
        OpenIdConnectConfigurationRetriever.GetAsync(
            server.Url(".well-known/openid-configuration", tenant).AbsoluteUri,
            new HttpDocumentRetriever(server.Http) { RequireHttps = server.Origin.StartsWith("https:", StringComparison.Ordinal) },
            Consumer.Cancellation);

    private async Task<JsonElement> GetJsonAsync(Uri url)
    {
        using var response = await server.Http.GetAsync(url, Consumer.Cancellation);
        return await Consumer.JsonAsync(response, HttpStatusCode.OK);
    }

    private static HashSet<string> Strings(JsonElement document, string member) => [.. Consumer.Strings(document, member)];

    // RFC 9068: the scopes are one space-separated claim.
    private static IEnumerable<string> ScopesOf(JsonWebToken token) =>
        token.Claims.Where(claim => claim.Type == "scope").SelectMany(claim => claim.Value.Split(' '));

    // RFC 7662: "aud" is a string or an array of strings.
    private static IEnumerable<string> AudiencesOf(JsonElement answer) =>
        answer.GetProperty("aud") is { ValueKind: JsonValueKind.Array } list ? list.EnumerateArray().Select(item => item.GetString()!) : [answer.GetProperty("aud").GetString()!];
}
