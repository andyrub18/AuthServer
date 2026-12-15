using System.Net;
using System.Text.Json;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>A product's API checks the tokens sent to it at the introspection endpoint, as an API client (RFC 7662, ADR-0005).</summary>
public sealed class IntrospectionTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Each_tenant_s_discovery_document_lists_revocation_and_introspection()
    {
        using var browser = factory.CreateBrowser();

        using var document = JsonDocument.Parse(
            await browser.Http.GetStringAsync(factory.Tenant.Url(".well-known/openid-configuration"), Cancellation));

        Assert.Equal($"https://localhost{factory.Tenant.Url("connect/revoke")}", document.RootElement.GetProperty("revocation_endpoint").GetString());
        Assert.Equal($"https://localhost{factory.Tenant.Url("connect/introspect")}", document.RootElement.GetProperty("introspection_endpoint").GetString());
    }

    [Fact]
    public async Task An_api_introspects_a_user_s_access_token_issued_for_it()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid email");
        using var browser = factory.CreateBrowser();

        var answer = await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.AccessToken);

        Assert.True(answer.GetProperty("active").GetBoolean());
        Assert.Equal(signIn.User.Id.ToString(), answer.GetProperty("sub").GetString());
        Assert.Equal(signIn.Client.ClientId, answer.GetProperty("client_id").GetString());
        Assert.Contains(signIn.Api.ClientId, answer.GetProperty("scope").GetString()!.Split(' '));
        Assert.Equal(signIn.User.Email, answer.GetProperty("email").GetString());
    }

    [Fact]
    public async Task An_api_learns_nothing_of_a_token_issued_for_another_api()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid email");
        var otherApi = await factory.CreateApiClientAsync(factory.Tenant, await factory.CreateApiScopeAsync(factory.Tenant));
        using var browser = factory.CreateBrowser();

        var answer = await Oidc.IntrospectAsync(browser.Http, otherApi, signIn.Tokens.AccessToken);

        Assert.False(answer.GetProperty("active").GetBoolean());
        Assert.Single(answer.EnumerateObject());
    }

    // OpenIddict lets any caller introspect an access token that names no audience; an API learns only of tokens issued for it.
    [Fact]
    public async Task An_api_learns_nothing_of_a_sign_in_token_that_names_no_api()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var apiClient = await factory.CreateApiClientAsync(factory.Tenant, api);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        var tokens = await SignInAsync(client, "openid email");
        using var browser = factory.CreateBrowser();

        var answer = await Oidc.IntrospectAsync(browser.Http, apiClient, tokens.AccessToken);

        Assert.False(answer.GetProperty("active").GetBoolean());
        Assert.Single(answer.EnumerateObject());
    }

    [Fact]
    public async Task An_api_learns_nothing_of_a_service_token_without_a_scope()
    {
        var apiClient = await factory.CreateApiClientAsync(factory.Tenant, await factory.CreateApiScopeAsync(factory.Tenant));
        var service = await factory.CreateServiceClientAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, scope: null);

        var answer = await Oidc.IntrospectAsync(browser.Http, apiClient, token);

        Assert.False(answer.GetProperty("active").GetBoolean());
        Assert.Single(answer.EnumerateObject());
    }

    [Fact]
    public async Task An_api_can_t_introspect_a_refresh_token()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid offline_access");
        using var browser = factory.CreateBrowser();

        var answer = await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.RefreshToken!);

        Assert.False(answer.GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task A_client_that_signs_users_in_can_t_introspect()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential, api);
        var tokens = await SignInAsync(client, $"openid {api}");
        using var browser = factory.CreateBrowser();

        using var response = await Oidc.PostAsClientAsync(browser.Http, client, "connect/introspect", ("token", tokens.AccessToken));

        Assert.Equal("unauthorized_client", await ErrorOfAsync(response));
    }

    [Fact]
    public async Task A_service_client_can_t_introspect()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, api);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, api);

        using var response = await Oidc.PostAsClientAsync(browser.Http, service, "connect/introspect", ("token", token));

        Assert.Equal("unauthorized_client", await ErrorOfAsync(response));
    }

    [Fact]
    public async Task An_api_proves_who_it_is_with_its_secret()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        using var browser = factory.CreateBrowser();

        using var response = await Oidc.PostAsClientAsync(browser.Http, signIn.Api with { Secret = "not-its-secret" }, "connect/introspect",
            ("token", signIn.Tokens.AccessToken));

        Assert.Equal("invalid_client", await ErrorOfAsync(response));
    }

    [Fact]
    public async Task A_token_from_another_tenant_is_inactive_for_an_api_of_the_same_name()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        var other = await factory.CreateTenantAsync();
        await factory.CreateApiScopeAsync(other, signIn.Api.ClientId);
        var sameNameApi = await factory.CreateApiClientAsync(other, signIn.Api.ClientId);
        using var browser = factory.CreateBrowser();

        var answer = await Oidc.IntrospectAsync(browser.Http, sameNameApi, signIn.Tokens.AccessToken);

        Assert.False(answer.GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task A_user_s_tokens_are_inactive_once_they_sign_out_everywhere()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, signIn.User.Email!, TestData.Password);

        var signOut = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth"), $"{factory.Tenant.Url("Auth")}?handler=SignOutEverywhere");

        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        Assert.False((await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.AccessToken)).GetProperty("active").GetBoolean());
        // Both the grants and the tokens: either alone would refuse the tokens, so each is checked on its own.
        Assert.All(await factory.GrantStatusesAsync(factory.Tenant, signIn.User.Id, OpenIddictConstants.AuthorizationTypes.AdHoc),
            status => Assert.Equal(OpenIddictConstants.Statuses.Revoked, status));
        Assert.All(await factory.TokenStatusesAsync(factory.Tenant, signIn.User.Id),
            status => Assert.Equal(OpenIddictConstants.Statuses.Revoked, status));
    }

    [Fact]
    public async Task A_disabled_user_s_tokens_are_inactive()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        using var browser = factory.CreateBrowser();

        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
        {
            await users.DisableAsync((await users.FindAsync(signIn.User.Id))!, Cancellation);
            return true;
        });

        Assert.False((await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.AccessToken)).GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task A_user_s_tokens_are_inactive_once_they_set_a_password_through_a_link()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        using var browser = factory.CreateBrowser();
        var secret = await factory.UseAsync<ActionTokenService, string>(factory.Tenant, tokens =>
            tokens.IssueAsync(signIn.User, ActionPurpose.PasswordReset, cancellationToken: Cancellation));

        var set = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"),
            ("Token", secret), ("Input.Password", "Changed-Passw0rd"), ("Input.ConfirmPassword", "Changed-Passw0rd"));

        Assert.Contains("Password set", await set.Content.ReadAsStringAsync(Cancellation));
        Assert.False((await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.AccessToken)).GetProperty("active").GetBoolean());
    }

    [Fact]
    public async Task A_user_s_tokens_are_inactive_once_the_admin_api_ends_their_sessions()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);

        var ended = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{signIn.User.Id}/sessions/end");

        Assert.Equal(HttpStatusCode.NoContent, ended.StatusCode);
        Assert.False((await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.AccessToken)).GetProperty("active").GetBoolean());
    }

    [Theory]
    [InlineData("/connect/introspect")]
    [InlineData("/connect/revoke")]
    public async Task Outside_a_tenant_there_is_no_such_endpoint(string path)
    {
        using var browser = factory.CreateBrowser();

        using var response = await browser.Http.PostAsync(path, new FormUrlEncodedContent([KeyValuePair.Create("token", "anything")]), Cancellation);

        // OpenIddict would answer with a JSON error. 405 is the host's own: its static assets' fallback route takes GET only.
        Assert.Contains(response.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
        Assert.Empty(await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task An_api_client_needs_an_api_scope_that_names_it_first()
    {
        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(factory.Tenant, clients => clients.CreateAsync(
            new ClientInput(TestData.Unique("no-such-api"), "Test API", ClientType.Api, [], [], []), Cancellation));

        Assert.False(result.Succeeded);
        Assert.Contains(result.Errors, error => error.Contains("first create an API scope", StringComparison.Ordinal));
    }

    [Fact]
    public async Task An_edited_api_client_stays_an_api_client()
    {
        var signIn = await SignInForApiAsync(factory.Tenant, "openid");
        var id = await factory.UseAsync<IOpenIddictApplicationManager, string>(factory.Tenant, async applications =>
            (await applications.GetIdAsync((await applications.FindByClientIdAsync(signIn.Api.ClientId, Cancellation))!, Cancellation))!);

        var update = await factory.UseAsync<ClientService, AdminResult<string?>>(factory.Tenant, clients =>
            clients.UpdateAsync(id, new ClientUpdate("Renamed API", [], [], []), Cancellation));

        Assert.True(update.Succeeded, string.Join(" ", update.Errors));
        Assert.Equal(ClientType.Api, (await factory.UseAsync<ClientService, ClientDetails?>(factory.Tenant, clients => clients.FindAsync(id, Cancellation)))!.Type);
        using var browser = factory.CreateBrowser();
        Assert.True((await Oidc.IntrospectAsync(browser.Http, signIn.Api, signIn.Tokens.AccessToken)).GetProperty("active").GetBoolean());
    }

    // OpenIddict logs each request and response; a login_hint and an introspection response's email are personal (CLAUDE.md rule 7).
    [Fact]
    public async Task Neither_a_login_hint_nor_an_introspection_response_puts_an_email_address_in_the_logs()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var apiClient = await factory.CreateApiClientAsync(factory.Tenant, api);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var pkce = Pkce.Create();

        var authorize = await browser.GetAsync(Oidc.AuthorizeUrl(client, $"openid email {api}", pkce) + "&login_hint=" + Uri.EscapeDataString(user.Email!));
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, Oidc.CodeFrom(authorize, client), pkce);
        var answer = await Oidc.IntrospectAsync(browser.Http, apiClient, tokens.AccessToken);

        Assert.Equal(user.Email, answer.GetProperty("email").GetString());
        Assert.False(factory.Logs.Contains(user.Email!), "An email address reached the logs.");
    }

    private async Task<TokenSet> SignInAsync(TestClient client, string scope)
    {
        var user = await factory.CreateUserAsync(client.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, scope, pkce, user.Email!, TestData.Password);
        return await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
    }

    /// <summary>A user signed in to a client with an API's scope, and that API's client.</summary>
    private async Task<ApiSignIn> SignInForApiAsync(TestTenant tenant, string scope)
    {
        var api = await factory.CreateApiScopeAsync(tenant);
        var apiClient = await factory.CreateApiClientAsync(tenant, api);
        var client = await factory.CreateClientAsync(tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"{scope} {api}", pkce, user.Email!, TestData.Password);
        return new ApiSignIn(apiClient, client, user, await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce));
    }

    private static async Task<string?> ErrorOfAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return document.RootElement.TryGetProperty("error", out var error) ? error.GetString() : null;
    }

    private sealed record ApiSignIn(TestClient Api, TestClient Client, User User, TokenSet Tokens);
}
