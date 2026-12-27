using System.Net;
using System.Text;
using System.Text.Json;
using AuthServer.Core;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The admin API's clients and API scopes (ADR-0007), under <c>admin.clients.manage</c>: admin scopes stay out of its reach, a new secret
/// stops the old one's tokens, and a scope a client is allowed isn't deleted from under it.
/// </summary>
public sealed class AdminApiClientsTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_client_is_created_read_listed_changed_and_deleted()
    {
        var (caller, token) = await ManagerAsync();
        using var browser = factory.CreateBrowser();
        var clientId = TestData.Unique("app");

        var created = await SendAsync(browser, token, HttpMethod.Post, "clients", new
        {
            clientId,
            displayName = "App",
            type = "public",
            redirectUris = new[] { $"https://{clientId}.test/callback" },
        });
        var id = (await AdminApi.ReadJsonAsync(created)).GetProperty("id").GetString()!;
        var listed = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Get, "clients"));
        var patched = await SendAsync(browser, token, HttpMethod.Patch, $"clients/{id}",
            Json("{\"displayName\":\"Renamed\",\"homeUri\":\"https://home.test/\"}"));
        var read = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Get, $"clients/{id}"));
        var deleted = await SendAsync(browser, token, HttpMethod.Delete, $"clients/{id}");
        var gone = await SendAsync(browser, token, HttpMethod.Get, $"clients/{id}");

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.EndsWith($"/api/admin/v1/clients/{id}", created.Headers.Location!.OriginalString);
        Assert.False((await AdminApi.ReadJsonAsync(created)).TryGetProperty("clientSecret", out _));
        Assert.Contains(listed.GetProperty("items").EnumerateArray(), item => item.GetProperty("clientId").GetString() == clientId);
        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        Assert.Equal(("Renamed", "https://home.test/", "public"),
            (read.GetProperty("displayName").GetString(), read.GetProperty("homeUri").GetString(), read.GetProperty("type").GetString()));
        Assert.Equal([$"https://{clientId}.test/callback"], read.GetProperty("redirectUris").EnumerateArray().Select(uri => uri.GetString()));
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Equal("client.not_found", await AdminApi.ProblemCodeAsync(gone));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.Client(clientId));
        Assert.Equal(
            [AuditActions.ClientCreated, AuditActions.ClientDeleted, AuditActions.ClientUpdated],
            events.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.All(events, e => Assert.Equal((AuditActorTypes.Client, caller.ClientId), (e.ActorType, e.ActorId)));
    }

    [Fact]
    public async Task A_confidential_client_s_secret_is_shown_once()
    {
        var (_, token) = await ManagerAsync();
        using var browser = factory.CreateBrowser();
        var clientId = TestData.Unique("web");

        var created = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Post, "clients", new
        {
            clientId,
            displayName = "Web",
            type = "confidential",
            redirectUris = new[] { $"https://{clientId}.test/callback" },
        }));
        var read = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Get, $"clients/{created.GetProperty("id").GetString()}"));

        Assert.True(await SecretIsValidAsync(clientId, created.GetProperty("clientSecret").GetString()!));
        Assert.False(read.TryGetProperty("clientSecret", out _));
    }

    [Fact]
    public async Task The_admin_api_grants_no_admin_scope()
    {
        var (_, token) = await ManagerAsync();
        var service = await factory.CreateServiceClientAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var created = await SendAsync(browser, token, HttpMethod.Post, "clients",
            new { clientId = TestData.Unique("service"), displayName = "Service", type = "service", scopes = new[] { AdminScopes.UsersRead } });
        var patched = await SendAsync(browser, token, HttpMethod.Patch, $"clients/{await IdOfAsync(service.ClientId)}",
            new { scopes = new[] { AdminScopes.AuditRead } });

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(created));
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(patched));
        Assert.Empty((await ClientAsync(service.ClientId))!.ApiScopes);
    }

    [Fact]
    public async Task A_client_holding_an_admin_scope_is_read_but_left_to_the_console()
    {
        var (caller, token) = await ManagerAsync();
        var privileged = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        var id = await IdOfAsync(privileged.ClientId);
        using var browser = factory.CreateBrowser();

        var read = await SendAsync(browser, token, HttpMethod.Get, $"clients/{id}");
        var patched = await SendAsync(browser, token, HttpMethod.Patch, $"clients/{id}", new { scopes = Array.Empty<string>() });
        var rotated = await SendAsync(browser, token, HttpMethod.Post, $"clients/{id}/secret");
        var deleted = await SendAsync(browser, token, HttpMethod.Delete, $"clients/{id}");
        var deletedItself = await SendAsync(browser, token, HttpMethod.Delete, $"clients/{await IdOfAsync(caller.ClientId)}");

        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Equal("client.protected", await AdminApi.ProblemCodeAsync(patched));
        Assert.Equal("client.protected", await AdminApi.ProblemCodeAsync(rotated));
        Assert.Equal("client.protected", await AdminApi.ProblemCodeAsync(deleted));
        Assert.Equal("client.protected", await AdminApi.ProblemCodeAsync(deletedItself));
        Assert.Equal([AdminScopes.UsersManage], (await ClientAsync(privileged.ClientId))!.ApiScopes);
        Assert.True(await SecretIsValidAsync(privileged.ClientId, privileged.Secret!));
    }

    [Fact]
    public async Task A_new_secret_replaces_the_old_one_and_stops_its_tokens()
    {
        var (_, token) = await ManagerAsync();
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var apiClient = await factory.CreateApiClientAsync(factory.Tenant, api);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, api);
        using var browser = factory.CreateBrowser();
        var issued = await Oidc.ClientCredentialsAsync(browser.Http, service, api);

        var rotated = await SendAsync(browser, token, HttpMethod.Post, $"clients/{await IdOfAsync(service.ClientId)}/secret");

        Assert.Equal(HttpStatusCode.OK, rotated.StatusCode);
        var secret = (await AdminApi.ReadJsonAsync(rotated)).GetProperty("clientSecret").GetString()!;
        Assert.False((await Oidc.IntrospectAsync(browser.Http, apiClient, issued)).GetProperty("active").GetBoolean());
        var withOld = await Oidc.PostTokenRequestAsync(browser.Http, service, ("grant_type", "client_credentials"), ("scope", api));
        Assert.Contains("invalid_client", await withOld.Content.ReadAsStringAsync(Cancellation));
        var renewed = await Oidc.ClientCredentialsAsync(browser.Http, service with { Secret = secret }, api);
        Assert.True((await Oidc.IntrospectAsync(browser.Http, apiClient, renewed)).GetProperty("active").GetBoolean());
        Assert.Single(await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.ClientSecretRotated && e.SubjectId == service.ClientId));
        Assert.False(factory.Logs.Contains(secret), "A client secret reached the logs.");
    }

    [Fact]
    public async Task A_public_client_has_no_secret_to_replace()
    {
        var (_, token) = await ManagerAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        var rotated = await SendAsync(browser, token, HttpMethod.Post, $"clients/{await IdOfAsync(client.ClientId)}/secret");

        Assert.Equal(HttpStatusCode.Conflict, rotated.StatusCode);
        Assert.Equal("client.no_secret", await AdminApi.ProblemCodeAsync(rotated));
    }

    [Fact]
    public async Task Deleting_a_client_deletes_its_grants_and_tokens()
    {
        var (_, token) = await ManagerAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        Assert.NotEmpty(await factory.TokenStatusesAsync(factory.Tenant, user.Id));

        var deleted = await SendAsync(browser, token, HttpMethod.Delete, $"clients/{await IdOfAsync(client.ClientId)}");

        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Empty(await factory.TokenStatusesAsync(factory.Tenant, user.Id));
        Assert.Empty(await factory.GrantStatusesAsync(factory.Tenant, user.Id, OpenIddictConstants.AuthorizationTypes.AdHoc));
        // The client itself is gone: OpenIddict refuses it before it looks at the token.
        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.Unauthorized, refresh.StatusCode);
        Assert.Contains("invalid_client", await refresh.Content.ReadAsStringAsync(Cancellation));
    }

    // OpenIddict deletes a client with its tokens in a serializable transaction, and PostgreSQL refuses one of two that overlap (40001):
    // the server tries it again instead of answering 500. Found by the contract suite, which deletes what it made in parallel.
    // Alone: the server tries 6 times (ADR-0008), which other tests' deletes at the same moment can use up.
    [Fact(DisableParallelization = true)]
    public async Task Clients_deleted_at_the_same_time_are_all_deleted()
    {
        var (_, token) = await ManagerAsync();
        using var browser = factory.CreateBrowser();
        var clients = await Task.WhenAll(Enumerable.Range(0, 12).Select(_ => factory.CreateServiceClientAsync(factory.Tenant)));
        await Task.WhenAll(clients.Select(client => Oidc.ClientCredentialsAsync(browser.Http, client, scope: null)));
        var ids = await Task.WhenAll(clients.Select(client => IdOfAsync(client.ClientId)));

        var deleted = await Task.WhenAll(ids.Select(id => SendAsync(browser, token, HttpMethod.Delete, $"clients/{id}")));

        Assert.All(deleted, response => Assert.Equal(HttpStatusCode.NoContent, response.StatusCode));
    }

    [Fact]
    public async Task A_taken_client_id_answers_409()
    {
        var (_, token) = await ManagerAsync();
        var existing = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, token, HttpMethod.Post, "clients", new
        {
            clientId = existing.ClientId,
            displayName = "Copy",
            type = "public",
            redirectUris = new[] { "https://copy.test/callback" },
        });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("client.id_taken", await AdminApi.ProblemCodeAsync(response));
    }

    [Theory]
    [InlineData("{\"redirectUris\":null}")]
    [InlineData("{\"displayName\":null}")]
    [InlineData("{\"displayName\":\"  \"}")]
    [InlineData("{\"type\":\"service\"}")]
    [InlineData("{\"redirectUris\":[\"not a uri\"]}")]
    [InlineData("{\"redirectUris\":[]}")]
    public async Task An_invalid_client_patch_answers_400(string json)
    {
        var (_, token) = await ManagerAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, token, HttpMethod.Patch, $"clients/{await IdOfAsync(client.ClientId)}", Json(json));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        Assert.Equal([client.RedirectUri], (await ClientAsync(client.ClientId))!.RedirectUris);
    }

    [Theory]
    [InlineData("javascript:alert(document.domain)")]
    [InlineData("data:text/html,<script>alert(1)</script>")]
    public async Task A_redirect_uri_that_runs_script_is_refused(string uri)
    {
        var (_, token) = await ManagerAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        var created = await SendAsync(browser, token, HttpMethod.Post, "clients",
            new { clientId = TestData.Unique("evil"), displayName = "Evil", type = "public", redirectUris = new[] { uri } });
        var patched = await SendAsync(browser, token, HttpMethod.Patch, $"clients/{await IdOfAsync(client.ClientId)}",
            new { postLogoutRedirectUris = new[] { uri } });

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(created));
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(patched));
        Assert.Equal([client.PostLogoutRedirectUri], (await ClientAsync(client.ClientId))!.PostLogoutRedirectUris);
    }

    [Fact]
    public async Task Null_list_items_are_refused()
    {
        var (_, token) = await ManagerAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        var created = await SendAsync(browser, token, HttpMethod.Post, "clients",
            Json($"{{\"clientId\":\"{TestData.Unique("service")}\",\"displayName\":\"S\",\"type\":\"service\",\"scopes\":[null]}}"));
        var patched = await SendAsync(browser, token, HttpMethod.Patch, $"clients/{await IdOfAsync(client.ClientId)}", Json("{\"redirectUris\":[null]}"));
        var scope = await SendAsync(browser, token, HttpMethod.Post, "scopes", Json($"{{\"name\":\"{TestData.Unique("api")}\",\"resources\":[null]}}"));

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(created));
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(patched));
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(scope));
    }

    [Fact]
    public async Task Answers_with_secrets_and_people_are_never_cached()
    {
        var (_, token) = await ManagerAsync();
        var user = await factory.CreateUserAsync(factory.Tenant);
        var reader = await ServiceTokenAsync(AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var created = await SendAsync(browser, token, HttpMethod.Post, "clients",
            new { clientId = TestData.Unique("service"), displayName = "Service", type = "service" });
        var read = await SendAsync(browser, reader, HttpMethod.Get, $"users/{user.Id}");

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.True(created.Headers.CacheControl?.NoStore);
        Assert.True(read.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task A_client_given_its_first_admin_scope_gets_a_new_secret_so_an_earlier_one_can_t_call_the_admin_api()
    {
        var (_, token) = await ManagerAsync();
        using var browser = factory.CreateBrowser();
        var clientId = TestData.Unique("provisioned");
        var created = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Post, "clients",
            new { clientId, displayName = "Provisioned", type = "service" }));
        var known = created.GetProperty("clientSecret").GetString()!;
        using var administrator = factory.CreateBrowser();
        var admin = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        await administrator.SignInAsync(factory.Tenant, admin.Email!, TestData.Password);
        var edit = factory.Tenant.Url($"Auth/Admin/Clients/Edit/{created.GetProperty("id").GetString()}");

        var page = await (await administrator.PostWithTokenFromAsync(edit, edit,
            ("Input.DisplayName", "Provisioned"), ("Input.Scopes", AdminScopes.UsersRead))).Content.ReadAsStringAsync(Cancellation);

        var shown = System.Text.RegularExpressions.Regex.Match(page, "id=\"client-secret\">([^<]+)<");
        Assert.True(shown.Success, "The new secret should be shown once.");
        Assert.False(await SecretIsValidAsync(clientId, known));
        Assert.True(await SecretIsValidAsync(clientId, shown.Groups[1].Value));
        Assert.Equal([AdminScopes.UsersRead], (await ClientAsync(clientId))!.ApiScopes);
        Assert.Contains(AuditActions.ClientSecretRotated, (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.Client(clientId))).Select(e => e.Action));
    }

    [Fact]
    public async Task Clients_and_scopes_need_the_clients_scope()
    {
        var token = await ServiceTokenAsync(AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var clients = await SendAsync(browser, token, HttpMethod.Get, "clients");
        var scopes = await SendAsync(browser, token, HttpMethod.Get, "scopes");

        Assert.Equal(HttpStatusCode.Forbidden, clients.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, scopes.StatusCode);
    }

    [Fact]
    public async Task Another_tenant_s_clients_and_scopes_aren_t_found()
    {
        var other = await factory.CreateTenantAsync();
        var theirClient = await factory.CreateClientAsync(other, ClientType.Public);
        var theirScope = await factory.CreateApiScopeAsync(other);
        var (_, token) = await ManagerAsync();
        using var browser = factory.CreateBrowser();
        var clientId = await factory.UseAsync<IOpenIddictApplicationManager, string>(other, async applications =>
            (await applications.GetIdAsync((await applications.FindByClientIdAsync(theirClient.ClientId, Cancellation))!, Cancellation))!);
        var scopeId = await factory.UseAsync<IOpenIddictScopeManager, string>(other, async scopes =>
            (await scopes.GetIdAsync((await scopes.FindByNameAsync(theirScope, Cancellation))!, Cancellation))!);

        var clientCalls = new[]
        {
            await SendAsync(browser, token, HttpMethod.Get, $"clients/{clientId}"),
            await SendAsync(browser, token, HttpMethod.Patch, $"clients/{clientId}", new { displayName = "Mine now" }),
            await SendAsync(browser, token, HttpMethod.Post, $"clients/{clientId}/secret"),
            await SendAsync(browser, token, HttpMethod.Delete, $"clients/{clientId}"),
        };
        var scopeCalls = new[]
        {
            await SendAsync(browser, token, HttpMethod.Get, $"scopes/{scopeId}"),
            await SendAsync(browser, token, HttpMethod.Patch, $"scopes/{scopeId}", new { description = "Mine now" }),
            await SendAsync(browser, token, HttpMethod.Delete, $"scopes/{scopeId}"),
        };

        foreach (var response in clientCalls)
            Assert.Equal("client.not_found", await AdminApi.ProblemCodeAsync(response));
        foreach (var response in scopeCalls)
            Assert.Equal("api_scope.not_found", await AdminApi.ProblemCodeAsync(response));
        var theirs = await factory.UseAsync<ClientService, ClientDetails?>(other, clients => clients.FindAsync(clientId, Cancellation));
        Assert.Equal("Test client", theirs!.DisplayName);
        Assert.True(await factory.UseAsync<IOpenIddictScopeManager, bool>(other, async scopes =>
            await scopes.FindByNameAsync(theirScope, Cancellation) is { } scope && await scopes.GetDescriptionAsync(scope, Cancellation) != "Mine now"));
    }

    [Fact]
    public async Task Tenants_manage_is_granted_only_in_the_operators_tenant()
    {
        Task<AdminResult<CreatedClient>> CreateIn(TestTenant tenant) =>
            factory.UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients => clients.CreateAsync(
                new ClientInput(TestData.Unique("operations"), "Operations", ClientType.Service, [], [], [AdminScopes.TenantsManage]), Cancellation));

        Assert.False((await CreateIn(factory.Tenant)).Succeeded);
        Assert.True((await CreateIn(factory.System)).Succeeded);
    }

    [Fact]
    public async Task A_scope_is_created_read_listed_changed_and_deleted()
    {
        var (_, token) = await ManagerAsync();
        using var browser = factory.CreateBrowser();
        var name = TestData.Unique("orders");

        var created = await SendAsync(browser, token, HttpMethod.Post, "scopes", new { name, displayName = "Orders", description = "Read orders" });
        var id = (await AdminApi.ReadJsonAsync(created)).GetProperty("id").GetString()!;
        var listed = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Get, "scopes"));
        var patched = await AdminApi.ReadJsonAsync(await SendAsync(browser, token, HttpMethod.Patch, $"scopes/{id}",
            Json("{\"description\":null,\"resources\":[\"orders-api\"]}")));
        var deleted = await SendAsync(browser, token, HttpMethod.Delete, $"scopes/{id}");
        var gone = await SendAsync(browser, token, HttpMethod.Get, $"scopes/{id}");

        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.Equal([name], (await AdminApi.ReadJsonAsync(created)).GetProperty("resources").EnumerateArray().Select(r => r.GetString()));
        Assert.Contains(listed.GetProperty("items").EnumerateArray(), item => item.GetProperty("name").GetString() == name);
        Assert.Equal(("Orders", JsonValueKind.Null), (patched.GetProperty("displayName").GetString(), patched.GetProperty("description").ValueKind));
        Assert.Equal(["orders-api"], patched.GetProperty("resources").EnumerateArray().Select(r => r.GetString()));
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
        Assert.Equal("api_scope.not_found", await AdminApi.ProblemCodeAsync(gone));
        Assert.Contains(AuditActions.ApiScopeDeleted, (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.ApiScope(name))).Select(e => e.Action));
    }

    [Fact]
    public async Task A_scope_a_client_is_allowed_isn_t_deleted_until_the_client_lets_it_go()
    {
        var (_, token) = await ManagerAsync();
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, api);
        var scopeId = await factory.UseAsync<IOpenIddictScopeManager, string>(factory.Tenant, async scopes =>
            (await scopes.GetIdAsync((await scopes.FindByNameAsync(api, Cancellation))!, Cancellation))!);
        using var browser = factory.CreateBrowser();

        var refused = await SendAsync(browser, token, HttpMethod.Delete, $"scopes/{scopeId}");
        await SendAsync(browser, token, HttpMethod.Patch, $"clients/{await IdOfAsync(service.ClientId)}", new { scopes = Array.Empty<string>() });
        var deleted = await SendAsync(browser, token, HttpMethod.Delete, $"scopes/{scopeId}");

        Assert.Equal(HttpStatusCode.Conflict, refused.StatusCode);
        var problem = await AdminApi.ReadJsonAsync(refused);
        Assert.Equal("api_scope.in_use", problem.GetProperty("code").GetString());
        Assert.Equal([service.ClientId], problem.GetProperty("clientIds").EnumerateArray().Select(c => c.GetString()));
        Assert.Equal(HttpStatusCode.NoContent, deleted.StatusCode);
    }

    [Fact]
    public async Task A_taken_scope_name_answers_409()
    {
        var (_, token) = await ManagerAsync();
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, token, HttpMethod.Post, "scopes", new { name = api });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("api_scope.name_taken", await AdminApi.ProblemCodeAsync(response));
    }

    private async Task<(TestClient Caller, string Token)> ManagerAsync()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.ClientsManage);
        using var browser = factory.CreateBrowser();
        return (service, await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.ClientsManage));
    }

    private async Task<string> ServiceTokenAsync(string scope)
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, scope);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, scope);
    }

    private Task<HttpResponseMessage> SendAsync(TestBrowser browser, string token, HttpMethod method, string path, object? body = null) =>
        AdminApi.SendAsync(browser.Http, factory.Tenant, token, method, path, body);

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");

    private Task<string> IdOfAsync(string clientId) =>
        factory.UseAsync<IOpenIddictApplicationManager, string>(factory.Tenant, async applications =>
            (await applications.GetIdAsync((await applications.FindByClientIdAsync(clientId, Cancellation))!, Cancellation))!);

    private async Task<ClientDetails?> ClientAsync(string clientId) =>
        await factory.UseAsync<ClientService, ClientDetails?>(factory.Tenant, async clients => await clients.FindAsync(await IdOfAsync(clientId), Cancellation));

    private Task<bool> SecretIsValidAsync(string clientId, string secret) =>
        factory.UseAsync<IOpenIddictApplicationManager, bool>(factory.Tenant, async applications =>
            await applications.ValidateClientSecretAsync((await applications.FindByClientIdAsync(clientId, Cancellation))!, secret, Cancellation));
}
