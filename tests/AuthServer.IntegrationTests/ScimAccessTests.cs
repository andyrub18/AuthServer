using System.Net;
using System.Net.Http.Headers;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>Who reaches a tenant's SCIM endpoint (ADR-0032): its own service clients with <c>admin.scim.manage</c>, and no one else.</summary>
public sealed class ScimAccessTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_token_request_without_a_scope_gets_the_directorys_and_none_of_the_clients_others()
    {
        var tenant = await factory.CreateTenantAsync();
        var api = await factory.CreateApiScopeAsync(tenant);
        var client = await factory.CreateServiceClientAsync(tenant, AdminScopes.ScimManage, AdminScopes.UsersManage, api);
        using var browser = factory.CreateBrowser();

        var answer = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "client_credentials"));
        var body = await AdminApi.ReadJsonAsync(answer);

        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
        // RFC 6749 (3.3): the server says which scope it chose.
        Assert.Equal("admin.scim.manage", body.GetProperty("scope").GetString());
        var token = body.GetProperty("access_token").GetString()!;
        var claims = await Oidc.ValidateAsync(browser.Http, tenant, token, "authserver-admin");
        Assert.Equal("admin.scim.manage", claims.GetClaim("scope").Value);
        Assert.Equal(["authserver-admin"], claims.Audiences);
        await Scim.ReadAsync(await new TestDirectory(tenant, client, token).SendAsync(browser.Http, HttpMethod.Get, "Users"));
        Assert.Equal("insufficient_scope", await AdminApi.ProblemCodeAsync(
            await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, "users/search", new { })));
    }

    [Fact]
    public async Task A_client_without_the_scope_gets_none_it_did_not_ask_for()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateServiceClientAsync(tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var body = await AdminApi.ReadJsonAsync(await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "client_credentials")));

        Assert.False(body.TryGetProperty("scope", out _));
        var directory = new TestDirectory(tenant, client, body.GetProperty("access_token").GetString()!);
        await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, "Users"), HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task Every_other_admin_scope_leaves_the_endpoint_closed()
    {
        var tenant = await factory.CreateTenantAsync();
        var others = AdminScopes.All.Where(scope => scope is not (AdminScopes.ScimManage or AdminScopes.TenantsManage)).ToArray();
        var client = await factory.CreateServiceClientAsync(tenant, others);
        using var browser = factory.CreateBrowser();
        var directory = new TestDirectory(tenant, client, await Oidc.ClientCredentialsAsync(browser.Http, client, string.Join(' ', others)));

        foreach (var (method, path) in new[] { (HttpMethod.Get, "Users"), (HttpMethod.Post, "Users"), (HttpMethod.Get, "Schemas"), (HttpMethod.Get, "Groups") })
        {
            var refused = await directory.SendAsync(browser.Http, method, path);
            Assert.Contains("admin.scim.manage", await Scim.RefusedAsync(refused, HttpStatusCode.Forbidden));
            Assert.Contains("insufficient_scope", refused.Headers.WwwAuthenticate.ToString());
        }
    }

    [Fact]
    public async Task Without_a_token_of_a_service_client_of_this_tenant_no_one_gets_in()
    {
        var directory = await factory.CreateDirectoryAsync();
        var elsewhere = await factory.CreateDirectoryAsync();
        var app = await factory.CreateClientAsync(directory.Tenant, ClientType.Public);
        var administrator = await factory.CreateUserAsync(directory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, app, "openid", pkce, administrator.Email!, TestData.Password);
        var users = await Oidc.RedeemCodeAsync(browser.Http, app, code, pkce);

        // Another tenant's directory, an administrator's own token, and nonsense.
        foreach (var token in new[] { elsewhere.Token, users.AccessToken, "nonsense" })
        {
            var refused = await (directory with { Token = token }).SendAsync(browser.Http, HttpMethod.Get, "Users");
            await Scim.RefusedAsync(refused, HttpStatusCode.Unauthorized);
            Assert.Contains("invalid_token", refused.Headers.WwwAuthenticate.ToString());
        }

        // The administrator's browser, with its session, and a token in the URL.
        foreach (var path in new[] { "scim/v2/Users", $"scim/v2/Users?access_token={directory.Token}", "scim/v2/ServiceProviderConfig" })
            await Scim.RefusedAsync(await browser.GetAsync(directory.Tenant.Url(path)), HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task A_revoked_token_and_a_deleted_clients_stop_working()
    {
        var one = await factory.CreateDirectoryAsync();
        var two = await factory.CreateDirectoryAsync(one.Tenant);
        using var browser = factory.CreateBrowser();

        await Oidc.RevokeAsync(browser.Http, one.Client, one.Token);
        await factory.UseAsync<ClientService, Core.AdminResult>(two.Tenant, async clients =>
            await clients.DeleteAsync((await clients.ListAsync(Cancellation)).Single(client => client.ClientId == two.Client.ClientId).Id, forAdminApi: false, Cancellation));

        foreach (var directory in new[] { one, two })
            await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, "Users"), HttpStatusCode.Unauthorized);
    }

    [Fact]
    public async Task One_tenants_directory_never_reaches_anothers_users()
    {
        var one = await factory.CreateDirectoryAsync();
        var two = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var (http, email, userName) = (browser.Http, $"{TestData.Unique("user")}@example.test", TestData.Unique("ada"));
        var id = Scim.IdOf(await one.CreateUserAsync(http, email, userName, "e-1"));

        await Scim.RefusedAsync(await two.SendAsync(http, HttpMethod.Get, $"Users/{id}"), HttpStatusCode.NotFound);
        await Scim.RefusedAsync(await two.SendAsync(http, HttpMethod.Delete, $"Users/{id}"), HttpStatusCode.NotFound);
        await Scim.RefusedAsync(await two.PatchAsync(http, id, """{ "op": "replace", "path": "active", "value": false }"""), HttpStatusCode.NotFound);
        await Scim.RefusedAsync(await two.SendAsync(http, HttpMethod.Put, $"Users/{id}", $$"""{ "userName": "{{email}}" }"""), HttpStatusCode.NotFound);
        foreach (var filter in new[] { $"id eq \"{id}\"", $"userName eq \"{userName}\"", $"emails.value eq \"{email}\"", "externalId eq \"e-1\"" })
            Assert.Empty(await two.FindAsync(http, filter));
        Assert.Equal(0, (await Scim.ReadAsync(await two.SendAsync(http, HttpMethod.Get, "Users"))).GetProperty("totalResults").GetInt32());

        // The same person in both: two users, and one change reaches one of them.
        var there = Scim.IdOf(await two.CreateUserAsync(http, email, userName, "e-1"));
        Assert.NotEqual(id, there);
        await two.SetActiveAsync(http, there, false);
        Assert.True((await Scim.ReadAsync(await one.SendAsync(http, HttpMethod.Get, $"Users/{id}"))).GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task The_admin_api_neither_makes_nor_changes_a_directorys_client()
    {
        var directory = await factory.CreateDirectoryAsync();
        var manager = await factory.CreateServiceClientAsync(directory.Tenant, AdminScopes.ClientsManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, manager, AdminScopes.ClientsManage);
        Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, object? body = null) =>
            AdminApi.SendAsync(browser.Http, directory.Tenant, token, method, path, body);

        var made = await SendAsync(HttpMethod.Post, "clients", new
        {
            clientId = TestData.Unique("directory"),
            displayName = "Directory",
            type = "service",
            apiScopes = new[] { "admin.scim.manage" },
        });
        var clients = (await AdminApi.ReadJsonAsync(await SendAsync(HttpMethod.Get, "clients"))).GetProperty("items").EnumerateArray();
        var path = $"clients/{clients.Single(client => client.GetProperty("clientId").GetString() == directory.Client.ClientId).GetProperty("id").GetString()}";

        Assert.Equal(HttpStatusCode.BadRequest, made.StatusCode);
        Assert.Equal("client.protected", await AdminApi.ProblemCodeAsync(await SendAsync(HttpMethod.Post, $"{path}/secret")));
        Assert.Equal("client.protected", await AdminApi.ProblemCodeAsync(await SendAsync(HttpMethod.Delete, path)));
    }

    [Fact]
    public async Task A_directory_past_its_budget_gets_429_and_when_to_come_back()
    {
        var directory = await factory.CreateDirectoryAsync();
        await using var server = factory.WithLimits([("RequestsPerServiceClient:Permits", "2")]);
        using var browser = AuthServerFactory.CreateBrowser(server);

        // One budget with its token requests.
        var own = directory with { Token = await Oidc.ClientCredentialsAsync(browser.Http, directory.Client, scope: null) };
        await Scim.ReadAsync(await own.SendAsync(browser.Http, HttpMethod.Get, "Users"));
        var limited = await own.SendAsync(browser.Http, HttpMethod.Get, "Users");

        await Scim.RefusedAsync(limited, HttpStatusCode.TooManyRequests);
        Assert.InRange(limited.Headers.RetryAfter!.Delta!.Value.TotalSeconds, 1, 60);
    }

    [Fact]
    public async Task Without_a_tenant_there_is_no_endpoint()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        using var request = new HttpRequestMessage(HttpMethod.Get, "/scim/v2/Users");
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", directory.Token);

        Assert.Equal(HttpStatusCode.NotFound, (await browser.Http.SendAsync(request, Cancellation)).StatusCode);
    }
}
