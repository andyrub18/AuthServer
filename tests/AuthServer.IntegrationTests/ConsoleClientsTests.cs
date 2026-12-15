using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The console's secret replacement and deletion pages for clients and API scopes (ADR-0007). Unlike the admin API, the console manages
/// clients that hold admin scopes.
/// </summary>
public sealed partial class ConsoleClientsTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Replacing_a_secret_shows_the_new_one_once_and_stops_the_old_one_and_its_tokens()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersRead);
        var (administrator, admin) = await SignInAsAdministratorAsync();
        using var _ = administrator;
        var secretPage = factory.Tenant.Url($"Auth/Admin/Clients/Secret/{await IdOfAsync(service.ClientId)}");

        Assert.DoesNotContain("client-secret", await ReadAsync(await administrator.GetAsync(secretPage)));
        var response = await administrator.SubmitFormAsync(secretPage);

        var shown = ClientSecret().Match(await ReadAsync(response));
        Assert.True(shown.Success, "The new secret should be shown once.");
        Assert.True(response.Headers.CacheControl?.NoStore, "No cache may keep the new secret.");
        Assert.False(await SecretIsValidAsync(service.ClientId, service.Secret!));
        Assert.True(await SecretIsValidAsync(service.ClientId, shown.Groups[1].Value));
        var refused = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{admin.Id}");
        Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        var rotated = Assert.Single(await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.ClientSecretRotated && e.SubjectId == service.ClientId));
        Assert.Equal((AuditActorTypes.User, admin.Id.ToString()), (rotated.ActorType, rotated.ActorId));
    }

    [Fact]
    public async Task A_public_client_has_no_secret_to_replace()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;
        var secretPage = factory.Tenant.Url($"Auth/Admin/Clients/Secret/{await IdOfAsync(client.ClientId)}");

        var page = await ReadAsync(await administrator.GetAsync(secretPage));
        var response = await administrator.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Admin/Clients"), secretPage);

        Assert.Contains("A public client has no secret.", page);
        Assert.DoesNotContain("<form method=\"post\" class=\"stacked\">", page);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain("client-secret", await ReadAsync(response));
    }

    [Fact]
    public async Task Deleting_a_client_after_a_confirmation_deletes_it()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential);
        var id = await IdOfAsync(client.ClientId);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;
        var deletePage = factory.Tenant.Url($"Auth/Admin/Clients/Delete/{id}");

        Assert.Contains(client.ClientId, await ReadAsync(await administrator.GetAsync(deletePage)));
        var response = await administrator.SubmitFormAsync(deletePage);

        Assert.Equal(factory.Tenant.Url("Auth/Admin/Clients"), Oidc.PathOf(response.Headers.Location!));
        Assert.Null(await factory.UseAsync<ClientService, ClientDetails?>(factory.Tenant, clients => clients.FindAsync(id, Cancellation)));
        Assert.Contains(AuditActions.ClientDeleted,
            (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.Client(client.ClientId))).Select(e => e.Action));
    }

    [Fact]
    public async Task The_console_deletes_a_client_that_holds_an_admin_scope()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.ClientsManage);
        var id = await IdOfAsync(service.ClientId);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;

        var response = await administrator.SubmitFormAsync(factory.Tenant.Url($"Auth/Admin/Clients/Delete/{id}"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Null(await factory.UseAsync<ClientService, ClientDetails?>(factory.Tenant, clients => clients.FindAsync(id, Cancellation)));
    }

    [Fact]
    public async Task The_edit_page_leads_to_the_secret_and_delete_pages()
    {
        var confidential = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential);
        var @public = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var confidentialId = await IdOfAsync(confidential.ClientId);
        var publicId = await IdOfAsync(@public.ClientId);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;

        var confidentialPage = await ReadAsync(await administrator.GetAsync(factory.Tenant.Url($"Auth/Admin/Clients/Edit/{confidentialId}")));
        var publicPage = await ReadAsync(await administrator.GetAsync(factory.Tenant.Url($"Auth/Admin/Clients/Edit/{publicId}")));

        Assert.Contains($"Clients/Secret/{confidentialId}", confidentialPage);
        Assert.Contains($"Clients/Delete/{confidentialId}", confidentialPage);
        Assert.DoesNotContain("Clients/Secret/", publicPage);
        Assert.Contains($"Clients/Delete/{publicId}", publicPage);
    }

    [Fact]
    public async Task A_scope_a_client_is_allowed_is_kept_and_the_page_names_the_client()
    {
        var scope = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential, [scope]);
        var id = await ScopeIdOfAsync(scope);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;
        var deletePage = factory.Tenant.Url($"Auth/Admin/Scopes/Delete/{id}");

        var page = await ReadAsync(await administrator.GetAsync(deletePage));
        var response = await administrator.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Admin/Scopes"), deletePage);

        Assert.Contains($"<code>{client.ClientId}</code>", page);
        Assert.DoesNotContain("Delete the scope", page);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(ScopeService.InUse.Message, await ReadAsync(response));
        Assert.NotNull(await factory.UseAsync<ScopeService, ScopeDetails?>(factory.Tenant, scopes => scopes.FindAsync(id, Cancellation)));
    }

    [Fact]
    public async Task Deleting_an_unused_scope_after_a_confirmation_deletes_it()
    {
        var scope = await factory.CreateApiScopeAsync(factory.Tenant);
        var id = await ScopeIdOfAsync(scope);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;
        var deletePage = factory.Tenant.Url($"Auth/Admin/Scopes/Delete/{id}");

        Assert.Contains($"Scopes/Delete/{id}", await ReadAsync(await administrator.GetAsync(factory.Tenant.Url($"Auth/Admin/Scopes/Edit/{id}"))));
        var response = await administrator.SubmitFormAsync(deletePage);

        Assert.Equal(factory.Tenant.Url("Auth/Admin/Scopes"), Oidc.PathOf(response.Headers.Location!));
        Assert.Null(await factory.UseAsync<ScopeService, ScopeDetails?>(factory.Tenant, scopes => scopes.FindAsync(id, Cancellation)));
        Assert.Contains(AuditActions.ApiScopeDeleted, (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.ApiScope(scope))).Select(e => e.Action));
    }

    [Fact]
    public async Task Another_tenant_s_clients_and_scopes_aren_t_found_in_the_console()
    {
        var other = await factory.CreateTenantAsync();
        var theirClient = await factory.CreateClientAsync(other, ClientType.Confidential);
        var theirScope = await factory.CreateApiScopeAsync(other);
        var clientId = await factory.UseAsync<IOpenIddictApplicationManager, string>(other, async applications =>
            (await applications.GetIdAsync((await applications.FindByClientIdAsync(theirClient.ClientId, Cancellation))!, Cancellation))!);
        var scopeId = await factory.UseAsync<IOpenIddictScopeManager, string>(other, async scopes =>
            (await scopes.GetIdAsync((await scopes.FindByNameAsync(theirScope, Cancellation))!, Cancellation))!);
        using var administrator = (await SignInAsAdministratorAsync()).Browser;
        var pages = new[]
        {
            factory.Tenant.Url($"Auth/Admin/Clients/Secret/{clientId}"),
            factory.Tenant.Url($"Auth/Admin/Clients/Delete/{clientId}"),
            factory.Tenant.Url($"Auth/Admin/Scopes/Delete/{scopeId}"),
        };

        foreach (var page in pages)
        {
            Assert.Equal(HttpStatusCode.NotFound, (await administrator.GetAsync(page)).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await administrator.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Admin/Clients"), page)).StatusCode);
        }

        Assert.True(await factory.UseAsync<IOpenIddictApplicationManager, bool>(other, async applications =>
            await applications.ValidateClientSecretAsync((await applications.FindByClientIdAsync(theirClient.ClientId, Cancellation))!, theirClient.Secret!, Cancellation)));
        Assert.NotNull(await factory.UseAsync<IOpenIddictScopeManager, object?>(other, async scopes => await scopes.FindByNameAsync(theirScope, Cancellation)));
    }

    [Fact]
    public async Task The_client_and_scope_pages_need_an_administrator()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential);
        var id = await IdOfAsync(client.ClientId);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var regular = factory.CreateBrowser();
        await regular.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var response = await regular.PostWithTokenFromAsync(factory.Tenant.Url("Auth"), factory.Tenant.Url($"Auth/Admin/Clients/Delete/{id}"));

        Assert.StartsWith(factory.Tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(response.Headers.Location!));
        Assert.NotNull(await factory.UseAsync<ClientService, ClientDetails?>(factory.Tenant, clients => clients.FindAsync(id, Cancellation)));
    }

    private async Task<(TestBrowser Browser, Core.Users.User Administrator)> SignInAsAdministratorAsync()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        return (browser, administrator);
    }

    private Task<string> IdOfAsync(string clientId) =>
        factory.UseAsync<IOpenIddictApplicationManager, string>(factory.Tenant, async applications =>
            (await applications.GetIdAsync((await applications.FindByClientIdAsync(clientId, Cancellation))!, Cancellation))!);

    private Task<string> ScopeIdOfAsync(string name) =>
        factory.UseAsync<IOpenIddictScopeManager, string>(factory.Tenant, async scopes =>
            (await scopes.GetIdAsync((await scopes.FindByNameAsync(name, Cancellation))!, Cancellation))!);

    private Task<bool> SecretIsValidAsync(string clientId, string secret) =>
        factory.UseAsync<IOpenIddictApplicationManager, bool>(factory.Tenant, async applications =>
            await applications.ValidateClientSecretAsync((await applications.FindByClientIdAsync(clientId, Cancellation))!, secret, Cancellation));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);

    [GeneratedRegex("id=\"client-secret\">([^<]+)<")]
    private static partial Regex ClientSecret();
}
