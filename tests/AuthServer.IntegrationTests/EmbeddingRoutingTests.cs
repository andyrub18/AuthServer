using System.Net;
using AuthServer.AspNetCore;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// An app that embeds AuthServer and has routes of its own on the server's paths, through real routing (ADR-0001, ADR-0004):
/// outside a tenant the app's routes answer, inside one only the server's endpoints, pages and assets do.
/// </summary>
public sealed class EmbeddingRoutingTests(EmbeddingApp app) : IClassFixture<EmbeddingApp>
{
    [Theory]
    [InlineData("GET", "/api/admin/reports")]
    [InlineData("GET", "/scim/v2/Users")]
    [InlineData("POST", "/connect/token")]
    [InlineData("GET", "/Auth/help")]
    [InlineData("GET", "/somewhere/else")]
    public async Task Outside_a_tenant_the_app_s_routes_on_the_server_s_paths_answer(string method, string path)
    {
        using var response = await app.Client.SendAsync(new HttpRequestMessage(new HttpMethod(method), path), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(EmbeddingApp.Answer, await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("api/admin/reports")]
    [InlineData("scim/reports")]
    [InlineData("Auth/help")]
    [InlineData("Auth/no-such-page")]
    [InlineData("connect/no-such-endpoint")]
    public async Task Inside_a_tenant_the_app_s_routes_and_fallback_don_t_answer(string path)
    {
        using var response = await app.Client.GetAsync(app.Tenant.Url(path), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Inside_a_tenant_the_server_s_token_endpoint_answers_rather_than_the_app_s()
    {
        using var response = await app.Client.PostAsync(app.Tenant.Url("connect/token"),
            new FormUrlEncodedContent([]), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("invalid_request", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Inside_a_tenant_the_server_s_pages_answer()
    {
        using var response = await app.Client.GetAsync(app.Tenant.Url("Auth/Account/Login"), TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}

/// <summary>A host app built the way the README says to embed AuthServer, on the tests' database, with routes of its own.</summary>
public class EmbeddingApp(AuthServerFactory factory) : IAsyncLifetime
{
    public const string Answer = "the app's own route";

    private WebApplication? _app;

    public HttpClient Client { get; private set; } = null!;

    public TestTenant Tenant => factory.Tenant;

    /// <summary>A browser for this app, which keeps cookies.</summary>
    public TestBrowser CreateBrowser()
    {
        var cookies = new CookieContainer();
        var handler = new CookieContainerHandler(cookies) { InnerHandler = _app!.GetTestServer().CreateHandler() };
        return new TestBrowser(new HttpClient(handler) { BaseAddress = Client.BaseAddress }, cookies);
    }

    /// <summary>Settings of its own for AuthServer, under <c>AuthServer</c>.</summary>
    protected virtual IEnumerable<(string Name, string Value)> Settings => [];

    /// <summary>What the app registers for itself, after AuthServer.</summary>
    protected virtual void ConfigureServices(IServiceCollection services)
    {
    }

    public async ValueTask InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions { EnvironmentName = "Testing" });
        builder.WebHost.UseTestServer();
        builder.Configuration.AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["AuthServer:Credentials:Mode"] = "Ephemeral",
            ["AuthServer:PublicOrigin"] = AuthServerFactory.PublicOrigin,
        });
        builder.Configuration.AddInMemoryCollection(Settings.Select(setting => KeyValuePair.Create($"AuthServer:{setting.Name}", (string?)setting.Value)));
        // The tenants' signing keys are protected with the key ring the server keeps in the database: an embedding app shares it.
        builder.Services.AddDataProtection().SetApplicationName("AuthServer").PersistKeysToDbContext<AuthServerDbContext>();
        builder.Services.AddAuthServer(builder.Configuration.GetSection("AuthServer"));
        builder.Services.AddAuthServerEntityFrameworkCore(factory.AppConnectionString);
        ConfigureServices(builder.Services);

        // A Web SDK app finds AuthServer's pages through the [ApplicationPart] the SDK generates; this test assembly isn't one.
        builder.Services.AddRazorPages().AddApplicationPart(typeof(AuthServerOptions).Assembly);

        var app = builder.Build();
        app.UseAuthServerTenancy();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapRazorPages();
        app.MapAuthServer();

        app.MapGet("/api/admin/reports", () => Answer);
        app.MapGet("/scim/v2/Users", () => Answer);
        app.MapGet("/scim/reports", () => Answer);
        app.MapPost("/connect/token", () => Answer);
        app.MapGet("/Auth/help", () => Answer);
        app.MapFallback(() => Answer);

        _app = app;
        await app.StartAsync();
        Client = app.GetTestClient();
        Client.BaseAddress = new Uri("https://localhost");
    }

    public async ValueTask DisposeAsync()
    {
        Client?.Dispose();
        if (_app is not null)
            await _app.DisposeAsync();
        GC.SuppressFinalize(this);
    }
}
