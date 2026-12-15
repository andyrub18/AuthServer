using System.Net;
using System.Text;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>
/// Tenants through the admin API (ADR-0007): <c>admin.tenants.manage</c>, for the operators' service clients only. A tenant comes with
/// its first administrator, invited by email, as in the console.
/// </summary>
public sealed class AdminApiTenantsTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_operators_service_client_creates_a_tenant_with_its_first_administrator()
    {
        var (_, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();
        var slug = Slug();
        var administrator = $"{TestData.Unique("owner")}@example.test";

        var response = await CreateAsync(browser, token, slug, administrator);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var body = await AdminApi.ReadJsonAsync(response);
        var tenant = new TestTenant(body.GetProperty("id").GetGuid(), slug);
        Assert.EndsWith($"/api/admin/v1/tenants/{tenant.Id}", response.Headers.Location!.OriginalString);
        Assert.Equal(("Acme", "closed", "active"),
            (body.GetProperty("displayName").GetString(), body.GetProperty("signUp").GetString(), body.GetProperty("status").GetString()));
        Assert.EndsWith($"/t/{slug}", body.GetProperty("issuer").GetString());
        Assert.Contains($"/t/{slug}/Auth/Account/Action", factory.LinkSentTo(administrator));
        var user = await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindByEmailAsync(administrator));
        Assert.True(user!.IsAdministrator);
        Assert.Equal(UserStatus.Invited, user.Status);
        Assert.False(factory.Logs.Contains(administrator), "The administrator's address reached the logs.");
    }

    [Fact]
    public async Task A_new_tenant_s_events_name_the_operators_client_without_its_address()
    {
        var (operations, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();

        var response = await CreateAsync(browser, token, Slug(), $"{TestData.Unique("owner")}@example.test");

        var tenant = new TestTenant((await AdminApi.ReadJsonAsync(response)).GetProperty("id").GetGuid(), "unused");
        var created = Assert.Single(await factory.AuditEventsAboutAsync(factory.System, AuditSubject.Tenant(tenant.Id)));
        Assert.Equal((AuditActions.TenantCreated, AuditActorTypes.Client, operations.ClientId), (created.Action, created.ActorType, created.ActorId));
        var inTenant = await factory.AuditEventsAsync(tenant, e => true);
        Assert.Equal([AuditActions.UserCreated, AuditActions.UserLinkIssued], inTenant.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.All(inTenant, e => Assert.Equal((AuditActorTypes.OperatorClient, operations.ClientId, null), (e.ActorType, e.ActorId, e.IpAddress)));
    }

    [Fact]
    public async Task Tenants_are_listed_by_id_a_page_at_a_time()
    {
        var (_, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();

        var first = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Get, "tenants?limit=1"));
        var cursor = first.GetProperty("next").GetGuid();
        var second = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Get, $"tenants?limit=2&cursor={cursor}"));

        var only = Assert.Single(first.GetProperty("items").EnumerateArray());
        Assert.Equal(cursor, only.GetProperty("id").GetGuid());
        Assert.Equal(2, second.GetProperty("items").GetArrayLength());
        Assert.DoesNotContain(second.GetProperty("items").EnumerateArray(), item => item.GetProperty("id").GetGuid() == cursor);
    }

    [Theory]
    [InlineData("tenants?limit=0")]
    [InlineData("tenants?limit=201")]
    [InlineData("tenants?cursor=nope")]
    public async Task An_invalid_page_answers_400(string path)
    {
        var (_, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Get, path);

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task A_tenant_is_read_and_changed()
    {
        var (_, token) = await OperationsAsync();
        var tenant = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        var patched = await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Patch, $"tenants/{tenant.Id}",
            Json("{\"displayName\":\"Renamed\",\"signUp\":\"open\"}"));
        var suspended = await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Patch, $"tenants/{tenant.Id}",
            Json("{\"status\":\"suspended\"}"));
        var read = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Get, $"tenants/{tenant.Id}"));
        var discovery = await browser.GetAsync(tenant.Url(".well-known/openid-configuration"));

        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        Assert.Equal(HttpStatusCode.OK, suspended.StatusCode);
        Assert.Equal(("Renamed", "open", "suspended", tenant.Slug),
            (read.GetProperty("displayName").GetString(), read.GetProperty("signUp").GetString(), read.GetProperty("status").GetString(),
                read.GetProperty("slug").GetString()));
        Assert.Equal(HttpStatusCode.NotFound, discovery.StatusCode);
        Assert.Equal(2, (await factory.AuditEventsAsync(factory.System,
            e => e.Action == AuditActions.TenantUpdated && e.SubjectId == tenant.Id.ToString())).Count);
    }

    [Fact]
    public async Task A_taken_slug_answers_409()
    {
        var (_, token) = await OperationsAsync();
        var tenant = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        var response = await CreateAsync(browser, token, tenant.Slug, $"{TestData.Unique("owner")}@example.test");

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("tenant.slug_taken", await AdminApi.ProblemCodeAsync(response));
    }

    [Theory]
    [InlineData("not-an-address")]
    [InlineData("")]
    public async Task An_invalid_administrator_creates_no_tenant(string administrator)
    {
        var (_, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();
        var slug = Slug();

        var response = await CreateAsync(browser, token, slug, administrator);

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        Assert.Null(await factory.UseAsync<ITenantStore, Tenant?>(factory.System, tenants => tenants.FindBySlugAsync(slug, Cancellation)));
    }

    [Theory]
    [InlineData("{\"status\":\"suspended\"}")]
    [InlineData("{\"signUp\":\"open\"}")]
    [InlineData("{\"status\":null}")]
    [InlineData("{\"slug\":\"other\"}")]
    public async Task The_operators_tenant_stays_active_and_closed(string json)
    {
        var (_, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Patch, $"tenants/{factory.System.Id}", Json(json));

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        var system = await factory.UseAsync<TenantService, Tenant?>(factory.System, tenants => tenants.FindAsync(factory.System.Id, Cancellation));
        Assert.Equal((TenantStatus.Active, SignUpMode.Closed), (system!.Status, system.SignUp));
    }

    [Fact]
    public async Task An_unknown_tenant_answers_404()
    {
        var (_, token) = await OperationsAsync();
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Get, $"tenants/{Guid.NewGuid()}");

        Assert.Equal("tenant.not_found", await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task An_operators_client_without_tenants_manage_is_refused()
    {
        var service = await factory.CreateServiceClientAsync(factory.System, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);

        var response = await AdminApi.SendAsync(browser.Http, factory.System, token, HttpMethod.Get, "tenants");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Tenants_manage_is_refused_outside_the_operators_tenant_even_with_the_permission()
    {
        // The console and ClientService never grant it there; this client gets the permission behind their backs.
        var service = await factory.CreateServiceClientAsync(factory.Tenant);
        await factory.UseAsync<IOpenIddictApplicationManager, bool>(factory.Tenant, async applications =>
        {
            var application = (await applications.FindByClientIdAsync(service.ClientId, Cancellation))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, Cancellation);
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.Prefixes.Scope + AdminScopes.TenantsManage);
            await applications.UpdateAsync(application, descriptor, Cancellation);
            return true;
        });
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.TenantsManage);

        var listed = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, "tenants");
        var created = await CreateAsync(browser, token, Slug(), $"{TestData.Unique("owner")}@example.test", factory.Tenant);

        Assert.Equal(HttpStatusCode.Forbidden, listed.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, created.StatusCode);
    }

    private async Task<(TestClient Client, string Token)> OperationsAsync()
    {
        var service = await factory.CreateServiceClientAsync(factory.System, AdminScopes.TenantsManage);
        using var browser = factory.CreateBrowser();
        return (service, await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.TenantsManage));
    }

    private Task<HttpResponseMessage> CreateAsync(TestBrowser browser, string token, string slug, string administrator, TestTenant? at = null) =>
        AdminApi.SendAsync(browser.Http, at ?? factory.System, token, HttpMethod.Post, "tenants",
            new { slug, displayName = "Acme", administrator = new { email = administrator, firstName = "Ada", lastName = "Lovelace" } });

    private static string Slug() => $"t{Guid.NewGuid():N}"[..20];

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");
}
