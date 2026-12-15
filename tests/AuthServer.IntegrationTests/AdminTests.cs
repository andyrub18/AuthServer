using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

public sealed partial class AdminTests(AuthServerFactory factory)
{
    [Fact]
    public async Task Admin_pages_require_an_administrator()
    {
        var clients = factory.Tenant.Url("Auth/Admin/Clients");

        using var anonymous = factory.CreateBrowser();
        var response = await anonymous.GetAsync(clients);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));

        var user = await factory.CreateUserAsync(factory.Tenant);
        using var regularUser = factory.CreateBrowser();
        await regularUser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        response = await regularUser.GetAsync(clients);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(response.Headers.Location!));

        using var administrator = await SignInAsAdministratorAsync(factory.Tenant);
        response = await administrator.GetAsync(clients);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task The_bootstrap_administrator_signs_in_to_the_system_tenant()
    {
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);

        var response = await browser.GetAsync(factory.System.Url("Auth/Admin/Tenants"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_confidential_client_created_in_the_admin_keeps_its_secret_when_edited()
    {
        using var administrator = await SignInAsAdministratorAsync(factory.Tenant);
        var clientId = TestData.Unique("web");

        var response = await administrator.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Clients/Create"),
            ("Input.ClientId", clientId),
            ("Input.DisplayName", "Web app"),
            ("Input.Type", nameof(ClientType.Confidential)),
            ("Input.RedirectUris", $"https://{clientId}.test/callback"));

        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var secret = ClientSecret().Match(page);
        Assert.True(secret.Success, "The new client's secret should be shown once.");
        Assert.True(await SecretIsValidAsync(clientId, secret.Groups[1].Value));

        var id = await factory.UseAsync<IOpenIddictApplicationManager, string?>(factory.Tenant, async applications =>
            await applications.GetIdAsync((await applications.FindByClientIdAsync(clientId))!));
        var update = await factory.UseAsync<ClientService, AdminResult<string?>>(factory.Tenant, clients => clients.UpdateAsync(
            id!, new ClientUpdate("Renamed web app", [$"https://{clientId}.test/callback"], [], []), TestContext.Current.CancellationToken));

        Assert.True(update.Succeeded, string.Join(" ", update.Errors));
        Assert.True(await SecretIsValidAsync(clientId, secret.Groups[1].Value));
    }

    [Fact]
    public async Task The_console_refuses_a_redirect_uri_that_runs_script()
    {
        using var administrator = await SignInAsAdministratorAsync(factory.Tenant);
        var clientId = TestData.Unique("spa");

        var response = await administrator.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Clients/Create"),
            ("Input.ClientId", clientId),
            ("Input.DisplayName", "Single-page app"),
            ("Input.Type", nameof(ClientType.Public)),
            ("Input.RedirectUris", "javascript:alert(document.domain)"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("must use https, http, or an app&#x27;s own scheme", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.Null(await factory.UseAsync<IOpenIddictApplicationManager, object?>(factory.Tenant, async applications =>
            await applications.FindByClientIdAsync(clientId)));
    }

    [Fact]
    public async Task A_service_client_created_in_the_admin_calls_the_admin_api_with_its_secret()
    {
        using var administrator = await SignInAsAdministratorAsync(factory.Tenant);
        var clientId = TestData.Unique("service");

        var response = await administrator.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Clients/Create"),
            ("Input.ClientId", clientId),
            ("Input.DisplayName", "Back end"),
            ("Input.Type", nameof(ClientType.Service)),
            ("Input.Scopes", AdminScopes.UsersRead));

        var secret = ClientSecret().Match(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.True(secret.Success, "The new service client's secret should be shown once.");
        var service = new TestClient(factory.Tenant, clientId, string.Empty, string.Empty, secret.Groups[1].Value);
        var token = await Oidc.ClientCredentialsAsync(administrator.Http, service, AdminScopes.UsersRead);
        var found = await AdminApi.SendAsync(administrator.Http, factory.Tenant, token, HttpMethod.Post, "users/lookup", new { email = "nobody@example.test" });
        Assert.Equal(HttpStatusCode.OK, found.StatusCode);
    }

    [Fact]
    public async Task Scopes_report_success_and_reject_duplicates_and_standard_names()
    {
        var name = await factory.CreateApiScopeAsync(factory.Tenant);
        var scopeId = await factory.UseAsync<IOpenIddictScopeManager, string?>(factory.Tenant, async scopes =>
            await scopes.GetIdAsync((await scopes.FindByNameAsync(name))!));

        var update = await factory.UseAsync<ScopeService, AdminResult>(factory.Tenant, scopes =>
            scopes.UpdateAsync(scopeId!, new ScopeUpdate("Renamed", "A description", ["orders-api"]), TestContext.Current.CancellationToken));
        var duplicate = await CreateScopeAsync(name);
        var standard = await CreateScopeAsync("openid");

        Assert.True(update.Succeeded, string.Join(" ", update.Errors));
        Assert.False(duplicate.Succeeded);
        Assert.False(standard.Succeeded);
    }

    private Task<AdminResult<string>> CreateScopeAsync(string name) =>
        factory.UseAsync<ScopeService, AdminResult<string>>(factory.Tenant, scopes =>
            scopes.CreateAsync(new ScopeInput(name, null, null, []), TestContext.Current.CancellationToken));

    private Task<bool> SecretIsValidAsync(string clientId, string secret) =>
        factory.UseAsync<IOpenIddictApplicationManager, bool>(factory.Tenant, async applications =>
            await applications.ValidateClientSecretAsync((await applications.FindByClientIdAsync(clientId))!, secret));

    [Fact]
    public async Task The_tenants_scope_is_offered_only_in_the_operators_tenant()
    {
        using var administrator = await SignInAsAdministratorAsync(factory.Tenant);
        using var operatorBrowser = await SignInAsAdministratorAsync(factory.System);

        var inTenant = await (await administrator.GetAsync(factory.Tenant.Url("Auth/Admin/Clients/Create"))).Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var inSystem = await (await operatorBrowser.GetAsync(factory.System.Url("Auth/Admin/Clients/Create"))).Content.ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.Contains($"value=\"{AdminScopes.ClientsManage}\"", inTenant);
        Assert.DoesNotContain(AdminScopes.TenantsManage, inTenant);
        Assert.Contains($"value=\"{AdminScopes.TenantsManage}\"", inSystem);
    }

    private async Task<TestBrowser> SignInAsAdministratorAsync(TestTenant tenant)
    {
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return browser;
    }

    [GeneratedRegex("id=\"client-secret\">([^<]+)<")]
    private static partial Regex ClientSecret();
}
