using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// Behind a TLS proxy (ADR-0009), the standalone server takes the client's scheme and address from the proxies it's told to trust, and
/// from no one else. OpenIddict's transport check stays on: a request is HTTPS only when it arrived so, or a trusted proxy says so.
/// </summary>
public sealed class ForwardedHeadersTests(AuthServerFactory factory)
{
    private const string ProxyAddress = "203.0.113.10"; // AuthServerFactory.ClientAddress: where every test request comes from
    private const string HttpsOnly = "This server only accepts HTTPS requests.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Without_known_proxies_forwarded_headers_are_ignored()
    {
        var client = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var http = HttpClientFor(factory);

        using var response = await TokenRequestAsync(http, client, ("X-Forwarded-Proto", "https"));

        Assert.Equal(HttpsOnly, await ErrorDescriptionAsync(response));
    }

    [Theory]
    [InlineData("ForwardedHeaders:KnownProxies:0", ProxyAddress)]
    [InlineData("ForwardedHeaders:KnownNetworks:0", "203.0.113.0/24")]
    public async Task Forwarded_headers_from_a_known_proxy_or_network_are_applied(string setting, string value)
    {
        var client = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var server = factory.WithWebHostBuilder(builder => builder.UseSetting(setting, value));
        using var http = HttpClientFor(server);

        using var response = await TokenRequestAsync(http, client, ("X-Forwarded-Proto", "https"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Forwarded_headers_from_another_address_are_ignored()
    {
        var client = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var server = factory.WithWebHostBuilder(builder => builder.UseSetting("ForwardedHeaders:KnownProxies:0", "198.51.100.7"));
        using var http = HttpClientFor(server);

        using var response = await TokenRequestAsync(http, client, ("X-Forwarded-Proto", "https"));

        Assert.Equal(HttpsOnly, await ErrorDescriptionAsync(response));
    }

    [Fact]
    public async Task Audit_events_record_the_client_address_a_known_proxy_forwards()
    {
        var client = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var server = factory.WithWebHostBuilder(builder => builder.UseSetting("ForwardedHeaders:KnownProxies:0", ProxyAddress));
        using var http = HttpClientFor(server);
        (string, string)[] forwarded = [("X-Forwarded-Proto", "https"), ("X-Forwarded-For", "198.51.100.23")];
        using var tokenResponse = await TokenRequestAsync(http, client, forwarded, AdminScopes.UsersManage);
        var token = (await AdminApi.ReadJsonAsync(tokenResponse)).GetProperty("access_token").GetString();

        using var request = new HttpRequestMessage(HttpMethod.Post, factory.Tenant.Url("api/admin/v1/users"))
        {
            Content = System.Net.Http.Json.JsonContent.Create(new { email = $"{TestData.Unique("forwarded")}@example.test" }),
        };
        request.Headers.Authorization = new("Bearer", token);
        foreach (var (name, value) in forwarded)
            request.Headers.Add(name, value);
        using var created = await http.SendAsync(request, Cancellation);

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var id = (await AdminApi.ReadJsonAsync(created)).GetProperty("id").GetGuid();
        var recorded = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(id)));
        Assert.Equal(IPAddress.Parse("198.51.100.23"), recorded.IpAddress);
    }

    [Theory]
    [InlineData("ForwardedHeaders:KnownProxies:0", "proxy.internal", "isn't an IP address")]
    [InlineData("ForwardedHeaders:KnownNetworks:0", "10.0.0.0/33", "isn't a network")]
    [InlineData("ForwardedHeaders:KnownNetworks:0", "0.0.0.0/0", "takes in every address")]
    [InlineData("ForwardedHeaders:KnownNetworks:0", "::/0", "takes in every address")]
    [InlineData("ForwardedHeaders:ForwardLimit", "0", "must be at least 1")]
    public void A_proxy_setting_that_makes_no_sense_stops_startup(string setting, string value, string expected)
    {
        using var server = factory.WithWebHostBuilder(builder => builder.UseSetting(setting, value));

        var error = Assert.ThrowsAny<Exception>(() => server.Services);

        Assert.Contains(expected, error.Message);
    }

    // ASPNETCORE_FORWARDEDHEADERS_ENABLED, which Microsoft's container guides suggest: it trusts every sender.
    [Fact]
    public void Asp_net_cores_own_forwarded_headers_switch_stops_startup()
    {
        using var server = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("FORWARDEDHEADERS_ENABLED", "true");
            builder.UseSetting("ForwardedHeaders:KnownProxies:0", ProxyAddress);
        });

        var error = Assert.ThrowsAny<Exception>(() => server.Services);

        Assert.Contains("ASPNETCORE_FORWARDEDHEADERS_ENABLED makes ASP.NET Core trust forwarded headers from every sender", error.Message);
    }

    private static Task<HttpResponseMessage> TokenRequestAsync(HttpClient http, TestClient client, params (string Name, string Value)[] headers) =>
        TokenRequestAsync(http, client, headers, AdminScopes.UsersRead);

    private static async Task<HttpResponseMessage> TokenRequestAsync(
        HttpClient http, TestClient client, (string Name, string Value)[] headers, string scope)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, client.Tenant.Url("connect/token"))
        {
            Content = new FormUrlEncodedContent(new Dictionary<string, string>
            {
                ["grant_type"] = "client_credentials",
                ["client_id"] = client.ClientId,
                ["client_secret"] = client.Secret!,
                ["scope"] = scope,
            }),
        };
        foreach (var (name, value) in headers)
            request.Headers.Add(name, value);
        return await http.SendAsync(request, Cancellation);
    }

    private static async Task<string?> ErrorDescriptionAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        return (await AdminApi.ReadJsonAsync(response)).GetProperty("error_description").GetString();
    }

    // Plain HTTP, as a TLS proxy forwards it.
    private static HttpClient HttpClientFor(WebApplicationFactory<Program> server) =>
        server.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("http://localhost"), AllowAutoRedirect = false });
}
