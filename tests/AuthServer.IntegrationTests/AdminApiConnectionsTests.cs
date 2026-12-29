using System.Net;
using System.Text;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The tenant's connections to its own identity providers through the admin API (ADR-0030), under <c>admin.connections.manage</c>. A
/// client that holds it can let a provider sign in as the tenant's users, so no other scope reaches them.
/// </summary>
public sealed class AdminApiConnectionsTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_connection_is_created_read_changed_and_deleted_and_its_secret_is_never_shown()
    {
        var (tenant, service, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        var domain = $"{TestData.Unique("d")}.example.test";
        var secret = TestData.Unique("a client secret");

        var creating = await SendAsync(browser, tenant, token, HttpMethod.Post, "connections", new
        {
            kind = "oidc",
            name = "Contoso",
            issuer = "https://idp.example.test/",
            clientId = "an-app",
            clientSecret = secret,
            domains = new[] { domain.ToUpperInvariant() },
        });
        var created = await AdminApi.ReadJsonAsync(creating);
        var id = created.GetProperty("id").GetGuid();
        var path = $"connections/{id}";
        var patched = await SendAsync(browser, tenant, token, HttpMethod.Patch, path,
            Json($$"""{ "clientSecret": "another secret", "createUsers": true, "domains": ["{{domain}}", "other.{{domain}}"] }"""));
        var read = await SendAsync(browser, tenant, token, HttpMethod.Get, path);
        var list = await SendAsync(browser, tenant, token, HttpMethod.Get, "connections");
        var changed = await AdminApi.ReadJsonAsync(read);

        Assert.Equal((HttpStatusCode.Created, HttpStatusCode.OK, HttpStatusCode.OK), (creating.StatusCode, patched.StatusCode, read.StatusCode));
        Assert.EndsWith($"/api/admin/v1/{path}", creating.Headers.Location!.OriginalString);
        Assert.Equal(("oidc", "Contoso", "https://idp.example.test/", "an-app"),
            (Text(created, "kind"), Text(created, "name"), Text(created, "issuer"), Text(created, "clientId")));
        Assert.Equal($"https://localhost{tenant.Url($"connect/upstream/{id}/callback")}", Text(created, "redirectUri"));
        Assert.Equal([domain], Strings(created, "domains"));
        Assert.Equal([false, false, false, true], new[] { "createUsers", "required", "trustsSecondFactor", "enabled" }.Select(name => created.GetProperty(name).GetBoolean()));
        Assert.True(changed.GetProperty("createUsers").GetBoolean());
        Assert.Equal([domain, $"other.{domain}"], Strings(changed, "domains").Order(StringComparer.Ordinal));
        Assert.Equal("Contoso", Text(changed, "name"));
        Assert.Equal("another secret", await factory.UseAsync<IConnectionStore, string?>(tenant, store => store.FindSecretAsync(id, Cancellation)));
        foreach (var answer in new[] { creating, patched, read, list })
        {
            Assert.True(answer.Headers.CacheControl?.NoStore);
            var body = await answer.Content.ReadAsStringAsync(Cancellation);
            Assert.DoesNotContain(secret, body);
            Assert.DoesNotContain("ecret\"", body);
        }

        Assert.Equal(HttpStatusCode.NoContent, (await SendAsync(browser, tenant, token, HttpMethod.Delete, path)).StatusCode);
        Assert.Equal(ConnectionService.NotFound.Code, await AdminApi.ProblemCodeAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, path)));
        Assert.Empty((await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "connections"))).GetProperty("items").EnumerateArray());
        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.Connection(id));
        Assert.Equal(["connection.created", "connection.deleted", "connection.updated"], events.Select(e => e.Action).Order());
        Assert.All(events, e => Assert.Equal((AuditActorTypes.Client, service.ClientId), (e.ActorType, e.ActorId)));
        Assert.Equal("client_secret domains create_users", AuditService.DataOf(events.Single(e => e.Action == AuditActions.ConnectionUpdated))["fields"]);
        Assert.False(factory.Logs.Contains(secret));
    }

    [Fact]
    public async Task Entra_takes_a_directory_and_Google_neither_a_directory_nor_an_issuer()
    {
        var (tenant, _, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        var directory = Guid.NewGuid();
        Task<HttpResponseMessage> CreateAsync(string kind, string? directoryId = null, string? issuer = null) =>
            SendAsync(browser, tenant, token, HttpMethod.Post, "connections", new
            {
                kind,
                directoryId,
                issuer,
                name = "Contoso",
                clientId = "an-app",
                clientSecret = "secret",
                domains = new[] { $"{TestData.Unique("d")}.example.test" },
            });

        Assert.Equal($"https://login.microsoftonline.com/{directory}/v2.0", Text(await AdminApi.ReadJsonAsync(await CreateAsync("entra", $"{directory}")), "issuer"));
        Assert.Equal("https://accounts.google.com", Text(await AdminApi.ReadJsonAsync(await CreateAsync("google")), "issuer"));
        foreach (var refused in new[]
        {
            await CreateAsync("entra", "common"), await CreateAsync("entra", "organizations"), await CreateAsync("entra"),
            // The directory of every personal Microsoft account.
            await CreateAsync("entra", "9188040d-6c67-4c5b-b112-36a304b66dad"),
            await CreateAsync("google", issuer: "https://idp.example.test"), await CreateAsync("oidc"), await CreateAsync("oidc", issuer: "http://idp.example.test"),
            await CreateAsync("oidc", issuer: "https://login.microsoftonline.com/common/v2.0"), await CreateAsync("oidc", issuer: "https://accounts.google.com"),
            await CreateAsync("ldap"),
        })
        {
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(refused));
        }
    }

    [Theory]
    [InlineData("""{ "kind": "google" }""")]
    [InlineData("""{ "issuer": "https://another.example.test" }""")]
    [InlineData("""{ "name": null }""")]
    [InlineData("""{ "clientSecret": null }""")]
    [InlineData("""{ "clientSecret": "" }""")]
    [InlineData("""{ "domains": null }""")]
    [InlineData("""{ "domains": [] }""")]
    [InlineData("""{ "domains": [null] }""")]
    [InlineData("""{ "domains": ["*.contoso.test"] }""")]
    [InlineData("""{ "required": null }""")]
    [InlineData("""{ "enabled": "yes" }""")]
    public async Task What_a_patch_cannot_say_changes_nothing(string patch)
    {
        var (tenant, _, token) = await TenantAsync();
        var connection = await factory.ConnectAsync(tenant);
        using var browser = factory.CreateBrowser();

        var refused = await SendAsync(browser, tenant, token, HttpMethod.Patch, $"connections/{connection.Id}", Json(patch));

        Assert.Equal((HttpStatusCode.BadRequest, "validation_failed"), (refused.StatusCode, await AdminApi.ProblemCodeAsync(refused)));
        Assert.DoesNotContain(await factory.AuditEventsAboutAsync(tenant, AuditSubject.Connection(connection.Id)), e => e.Action == AuditActions.ConnectionUpdated);
    }

    [Fact]
    public async Task A_domain_belongs_to_one_connection_of_the_tenant()
    {
        var (tenant, _, token) = await TenantAsync();
        var (one, two) = (await factory.ConnectAsync(tenant), await factory.ConnectAsync(tenant));
        using var browser = factory.CreateBrowser();

        var refused = await SendAsync(browser, tenant, token, HttpMethod.Patch, $"connections/{two.Id}", new { domains = new[] { two.Domain, one.Domain } });

        Assert.Equal((HttpStatusCode.Conflict, "connection.domain_taken"), (refused.StatusCode, await AdminApi.ProblemCodeAsync(refused)));
        Assert.Equal([two.Domain], Strings(await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, $"connections/{two.Id}")), "domains"));
        // Another tenant can have the same one.
        var (other, _, otherToken) = await TenantAsync();
        var accepted = await SendAsync(browser, other, otherToken, HttpMethod.Post, "connections",
            new { kind = "google", name = "Google", clientId = "app", clientSecret = "secret", domains = new[] { one.Domain } });
        Assert.Equal(HttpStatusCode.Created, accepted.StatusCode);
    }

    [Fact]
    public async Task Connections_created_at_once_stay_within_the_tenant_s_limit_and_one_domain_each()
    {
        var tenant = await factory.CreateTenantAsync();
        for (var i = 0; i < ConnectionService.MaxPerTenant - 2; i++)
            await factory.ConnectAsync(tenant);
        var domain = $"{TestData.Unique("d")}.example.test";
        Task<string?> CreateAsync(string itsDomain) => factory.UseAsync<ConnectionService, string?>(tenant, async connections =>
            (await connections.CreateAsync(new ConnectionInput(ConnectionKind.Google, "Google", "app", "secret", [itsDomain]), Cancellation)).Code);

        var sameDomain = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => CreateAsync(domain)));
        var others = await Task.WhenAll(Enumerable.Range(0, 4).Select(_ => CreateAsync($"{TestData.Unique("d")}.example.test")));

        Assert.Equal(1, sameDomain.Count(code => code is null));
        Assert.Equal(3, sameDomain.Count(code => code == ConnectionService.DomainTaken.Code));
        Assert.Equal(1, others.Count(code => code is null));
        Assert.Equal(3, others.Count(code => code == ConnectionService.TooMany.Code));
    }

    [Fact]
    public async Task No_other_scope_and_no_other_tenant_s_token_reaches_connections()
    {
        var tenant = await factory.CreateTenantAsync();
        var connection = await factory.ConnectAsync(tenant);
        string[] others = [AdminScopes.UsersManage, AdminScopes.ClientsManage, AdminScopes.TenantManage, AdminScopes.AuditRead];
        var service = await factory.CreateServiceClientAsync(tenant, others);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, string.Join(' ', others));
        var (elsewhere, _, elsewhereToken) = await TenantAsync();

        foreach (var (method, path) in new[] { (HttpMethod.Get, "connections"), (HttpMethod.Post, "connections"), (HttpMethod.Get, $"connections/{connection.Id}"), (HttpMethod.Patch, $"connections/{connection.Id}"), (HttpMethod.Delete, $"connections/{connection.Id}") })
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(browser, tenant, token, method, path)).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await SendAsync(browser, tenant, elsewhereToken, method, path)).StatusCode);
        }

        Assert.Equal(HttpStatusCode.NotFound, (await SendAsync(browser, elsewhere, elsewhereToken, HttpMethod.Delete, $"connections/{connection.Id}")).StatusCode);
        Assert.Single(await factory.UseAsync<ConnectionService, IReadOnlyList<ConnectionDetails>>(tenant, connections => connections.ListAsync(Cancellation)));
    }

    [Fact]
    public async Task The_admin_API_never_grants_the_scope()
    {
        var tenant = await factory.CreateTenantAsync();
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.ClientsManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.ClientsManage);

        var refused = await SendAsync(browser, tenant, token, HttpMethod.Post, "clients",
            new { clientId = TestData.Unique("client"), displayName = "Mine", type = "service", scopes = new[] { AdminScopes.ConnectionsManage } });

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    private async Task<(TestTenant Tenant, TestClient Service, string Token)> TenantAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.ConnectionsManage);
        using var browser = factory.CreateBrowser();
        return (tenant, service, await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.ConnectionsManage));
    }

    private static Task<HttpResponseMessage> SendAsync(TestBrowser browser, TestTenant tenant, string token, HttpMethod method, string path, object? body = null) =>
        AdminApi.SendAsync(browser.Http, tenant, token, method, path, body);

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/merge-patch+json");

    private static string? Text(JsonElement element, string member) => element.GetProperty(member).GetString();

    private static List<string> Strings(JsonElement element, string member) => [.. element.GetProperty(member).EnumerateArray().Select(item => item.GetString()!)];
}
