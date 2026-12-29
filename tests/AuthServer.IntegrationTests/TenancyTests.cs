using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using AuthServer.Core;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>Tenants are separate identity providers on one server (ADR-0001): nothing issued or stored in one counts in another.</summary>
public sealed class TenancyTests(AuthServerFactory factory)
{
    private const string SessionCookie = ".AuthServer.Session";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Each_tenant_has_its_own_issuer_endpoints_and_signing_key()
    {
        var other = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        var mine = await Oidc.DiscoverAsync(browser.Http, factory.Tenant);
        var theirs = await Oidc.DiscoverAsync(browser.Http, other);

        Assert.Equal(Absolute(TenantRoot(factory.Tenant)), mine.Issuer);
        Assert.Equal(Absolute(factory.Tenant.Url("connect/authorize")), mine.AuthorizationEndpoint);
        Assert.Equal(Absolute(factory.Tenant.Url("connect/token")), mine.TokenEndpoint);
        Assert.Equal(Absolute(TenantRoot(other)), theirs.Issuer);

        // One key each, the tenant's own: the server's fallback key is never published.
        Assert.NotEqual(Assert.Single(mine.SigningKeys).KeyId, Assert.Single(theirs.SigningKeys).KeyId);
        Assert.Equal(["RS256"], mine.IdTokenSigningAlgValuesSupported);
    }

    [Fact]
    public async Task An_access_token_from_one_tenant_does_not_validate_against_another()
    {
        var other = await factory.CreateTenantAsync();
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        using var browser = factory.CreateBrowser();
        var tokens = await SignInAsync(browser, client, $"openid {api}");

        Assert.True((await Oidc.TryValidateAsync(browser.Http, factory.Tenant, tokens.AccessToken, api)).IsValid);
        Assert.False((await Oidc.TryValidateAsync(browser.Http, other, tokens.AccessToken, api)).IsValid);
    }

    [Fact]
    public async Task Userinfo_refuses_an_access_token_from_another_tenant()
    {
        var other = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();
        var tokens = await SignInAsync(browser, client, "openid");

        using var request = new HttpRequestMessage(HttpMethod.Get, other.Url("connect/userinfo"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        var response = await browser.Http.SendAsync(request, Cancellation);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_code_is_refused_by_another_tenant_with_a_client_of_the_same_id()
    {
        var (mine, theirs) = await CreateClientInTwoTenantsAsync();
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, mine, "openid", pkce, user.Email!, TestData.Password);

        var response = await Oidc.PostTokenRequestAsync(browser.Http, theirs,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", theirs.RedirectUri), ("code_verifier", pkce.Verifier));

        await AssertInvalidGrantAsync(response);
    }

    [Fact]
    public async Task A_refresh_token_is_refused_by_another_tenant_with_a_client_of_the_same_id()
    {
        var (mine, theirs) = await CreateClientInTwoTenantsAsync();
        using var browser = factory.CreateBrowser();
        var tokens = await SignInAsync(browser, mine, "openid offline_access");

        var response = await Oidc.PostTokenRequestAsync(browser.Http, theirs,
            ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));

        await AssertInvalidGrantAsync(response);
    }

    [Fact]
    public async Task A_session_belongs_to_the_tenant_it_was_opened_in()
    {
        var other = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        // The cookie's path keeps browsers from sending it to another tenant…
        var session = browser.Cookies.GetAllCookies().Where(cookie => cookie.Name.StartsWith(SessionCookie, StringComparison.Ordinal)).ToList();
        Assert.NotEmpty(session);
        Assert.All(session, cookie => Assert.Equal(TenantRoot(factory.Tenant), cookie.Path));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);

        // …and sent there anyway, the server refuses it.
        foreach (var cookie in session)
            browser.Cookies.Add(new Cookie(cookie.Name, cookie.Value, TenantRoot(other), cookie.Domain) { Secure = true, HttpOnly = true });
        var response = await browser.GetAsync(other.Url("Auth"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(other.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task A_user_cannot_sign_in_at_another_tenant()
    {
        var other = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var response = await browser.SubmitFormAsync(other.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("Invalid email or password.", await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task The_same_email_can_have_an_account_in_each_tenant()
    {
        var other = await factory.CreateTenantAsync();
        var email = $"{TestData.Unique("shared")}@example.test";

        var mine = await factory.CreateUserAsync(factory.Tenant, email: email);
        var theirs = await factory.CreateUserAsync(other, email: email);

        Assert.NotEqual(mine.Id, theirs.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, email, TestData.Password);
        await browser.SignInAsync(other, email, TestData.Password);
    }

    [Fact]
    public async Task Unknown_and_suspended_tenants_are_not_found()
    {
        var suspended = await factory.CreateTenantAsync();
        var result = await factory.UseAsync<TenantService, AdminResult>(factory.System, tenants =>
            tenants.UpdateAsync(suspended.Id, new TenantUpdate("Test tenant", SignUpMode.Closed, TenantStatus.Suspended, Theme: null), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));

        using var browser = factory.CreateBrowser();
        foreach (var url in new[]
        {
            "/t/no-such-tenant/.well-known/openid-configuration",
            "/t/no-such-tenant/Auth/Account/Login",
            "/t/SYSTEM/Auth/Account/Login",
            suspended.Url(".well-known/openid-configuration"),
            suspended.Url("Auth/Account/Login"),
        })
        {
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(url)).StatusCode);
        }
    }

    [Theory]
    [InlineData("GET", "/connect/authorize")]
    [InlineData("POST", "/connect/token")]
    [InlineData("GET", "/connect/userinfo")]
    [InlineData("GET", "/.well-known/openid-configuration")]
    [InlineData("GET", "/.well-known/jwks")]
    [InlineData("GET", "/Auth")]
    [InlineData("GET", "/Auth/Account/Login")]
    [InlineData("GET", "/Auth/Account/Register")]
    [InlineData("GET", "/Auth/Admin/Tenants")]
    [InlineData("GET", "/t")]
    [InlineData("GET", "/t/")]
    public async Task Server_paths_outside_a_tenant_are_not_found(string method, string path)
    {
        using var browser = factory.CreateBrowser();

        var response = await browser.Http.SendAsync(new HttpRequestMessage(new HttpMethod(method), path), Cancellation);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Only_the_server_s_paths_exist_inside_a_tenant()
    {
        using var browser = factory.CreateBrowser();

        // The host's own routes ("/" redirects to the system tenant) aren't repeated under every tenant.
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(factory.Tenant.Url(""))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(factory.Tenant.Url("anything/else"))).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync($"/T/{factory.Tenant.Slug}/Auth/Account/Login")).StatusCode);

        // The server's static files are, since its pages link to them relative to the tenant.
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(factory.Tenant.Url("_content/AuthServer.AspNetCore/css/authserver.css"))).StatusCode);
    }

    [Fact]
    public async Task The_error_page_works_outside_a_tenant()
    {
        using var browser = factory.CreateBrowser();

        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync("/Auth/Error")).StatusCode);
    }

    [Fact]
    public async Task Sign_up_is_not_found_where_the_tenant_keeps_it_closed()
    {
        var closed = await factory.CreateTenantAsync(SignUpMode.Closed);
        using var browser = factory.CreateBrowser();

        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(closed.Url("Auth/Account/Register"))).StatusCode);
        Assert.DoesNotContain("Account/Register", await browser.Http.GetStringAsync(closed.Url("Auth/Account/Login"), Cancellation));
        Assert.Contains("Account/Register", await browser.Http.GetStringAsync(factory.Tenant.Url("Auth/Account/Login"), Cancellation));

        var email = $"{TestData.Unique("closed")}@example.test";
        var response = await browser.PostWithTokenFromAsync(closed.Url("Auth/Account/Login"), closed.Url("Auth/Account/Register"),
            ("Input.FirstName", "Ada"), ("Input.LastName", "Lovelace"), ("Input.Email", email));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Null(factory.Emails.LastSentTo(email));
    }

    [Fact]
    public async Task Only_the_system_tenant_s_administrators_manage_tenants()
    {
        using var tenantAdministrator = await SignInAsync(factory.Tenant, isAdministrator: true);
        var response = await tenantAdministrator.GetAsync(factory.Tenant.Url("Auth/Admin/Tenants"));
        AssertAccessDenied(response, factory.Tenant);

        using var systemUser = await SignInAsync(factory.System, isAdministrator: false);
        response = await systemUser.GetAsync(factory.System.Url("Auth/Admin/Tenants"));
        AssertAccessDenied(response, factory.System);
    }

    [Fact]
    public async Task An_operator_creates_a_tenant_that_serves_its_own_discovery_document()
    {
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];

        var response = await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Created by an operator"), ("Input.SignUp", nameof(SignUpMode.Closed)),
            ("Input.AdministratorEmail", $"{TestData.Unique("first")}@example.test"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var tenant = await factory.FindTenantAsync(slug);
        Assert.Equal(Absolute(TenantRoot(tenant)), (await Oidc.DiscoverAsync(browser.Http, tenant)).Issuer);
    }

    [Fact]
    public async Task A_tenant_isn_t_created_when_its_first_administrator_can_t_be()
    {
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];

        // A valid address, but Identity doesn't allow the apostrophe in user names.
        var response = await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Not created"), ("Input.SignUp", nameof(SignUpMode.Closed)),
            ("Input.AdministratorEmail", "o'neil@example.test"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("characters that aren&#x27;t allowed", await response.Content.ReadAsStringAsync(Cancellation));
        await using var scope = factory.Services.CreateAsyncScope();
        Assert.Null(await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindBySlugAsync(slug, Cancellation));
    }

    [Fact]
    public async Task A_new_tenant_s_first_administrator_is_invited_into_that_tenant()
    {
        using var operatorBrowser = factory.CreateBrowser();
        await operatorBrowser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];
        var email = $"{TestData.Unique("first")}@example.test";

        await operatorBrowser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Invited tenant"), ("Input.SignUp", nameof(SignUpMode.Closed)),
            ("Input.AdministratorEmail", email), ("Input.AdministratorFirstName", "Grace"));

        var tenant = await factory.FindTenantAsync(slug);
        var link = factory.LinkSentTo(email);
        Assert.StartsWith(tenant.Url("Auth/Account/Action?token="), link);
        using var browser = factory.CreateBrowser();
        var used = await browser.PostWithTokenFromAsync(tenant.Url("Auth/Account/Login"), tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", TestData.Password), ("Input.ConfirmPassword", TestData.Password));
        Assert.Contains("Password set", await used.Content.ReadAsStringAsync(Cancellation));
        await browser.SignInAsync(tenant, email, TestData.Password);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth/Admin/Users"))).StatusCode);
        Assert.Null(await factory.UseAsync<UserAdminService, User?>(factory.System, users => users.FindByEmailAsync(email)));
    }

    [Fact]
    public async Task A_new_tenant_s_first_invitation_is_written_in_that_tenant_s_name_not_the_operators()
    {
        using var operatorBrowser = factory.CreateBrowser();
        await operatorBrowser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];
        var email = $"{TestData.Unique("first")}@example.test";
        var displayName = TestData.Unique("Named tenant");

        await operatorBrowser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", displayName), ("Input.SignUp", nameof(SignUpMode.Closed)),
            ("Input.AdministratorEmail", email), ("Input.AdministratorFirstName", "Grace"));

        var invitation = Assert.Single(factory.Emails.SentTo(email));
        Assert.Contains($"at {displayName}.", invitation.TextBody, StringComparison.Ordinal);
        Assert.DoesNotContain("Operators", invitation.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_new_tenant_s_first_invitation_goes_through_a_sender_that_sees_that_tenant()
    {
        // An embedding app's sender may choose its mail settings by the tenant: it's scoped, and reads the tenant of its scope.
        var seen = new ConcurrentQueue<(string To, string? Tenant)>();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddScoped<IEmailSender>(provider => new TenantNotingSender(provider.GetRequiredService<ITenantContext>(), seen))));
        using var operatorBrowser = AuthServerFactory.CreateBrowser(server);
        await operatorBrowser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];
        var email = $"{TestData.Unique("first")}@example.test";

        await operatorBrowser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Noted tenant"), ("Input.SignUp", nameof(SignUpMode.Closed)),
            ("Input.AdministratorEmail", email), ("Input.AdministratorFirstName", "Grace"));

        Assert.Equal(slug, Assert.Single(seen, sent => sent.To == email).Tenant);
    }

    private sealed class TenantNotingSender(ITenantContext tenantContext, ConcurrentQueue<(string To, string? Tenant)> seen) : IEmailSender
    {
        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default)
        {
            seen.Enqueue((message.To, tenantContext.Current?.Slug));
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task A_tenant_administrator_sees_only_their_tenant_s_clients_and_users()
    {
        var other = await factory.CreateTenantAsync();
        var theirClient = await factory.CreateClientAsync(other, ClientType.Public);
        var theirUser = await factory.CreateUserAsync(other);
        var myClient = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var myUser = await factory.CreateUserAsync(factory.Tenant);
        using var browser = await SignInAsync(factory.Tenant, isAdministrator: true);
        var usersPage = factory.Tenant.Url("Auth/Admin/Users");

        var clients = await browser.Http.GetStringAsync(factory.Tenant.Url("Auth/Admin/Clients"), Cancellation);
        var mine = await (await browser.SubmitFormAsync(usersPage, ("Search.Query", myUser.Email!))).Content.ReadAsStringAsync(Cancellation);
        var theirs = await (await browser.SubmitFormAsync(usersPage, ("Search.Query", theirUser.Email!))).Content.ReadAsStringAsync(Cancellation);

        Assert.Contains(myClient.ClientId, clients);
        Assert.DoesNotContain(theirClient.ClientId, clients);
        Assert.Contains($"{myUser.Email}</a>", mine);
        Assert.Contains("No users found.", theirs);
        Assert.DoesNotContain($"{theirUser.Email}</a>", theirs);
    }

    [Fact]
    public async Task A_tenant_administrator_cannot_open_another_tenant_s_client_by_id()
    {
        var other = await factory.CreateTenantAsync();
        var theirClient = await factory.CreateClientAsync(other, ClientType.Public);
        var id = await factory.UseAsync<IOpenIddictApplicationManager, string?>(other, async applications =>
            await applications.GetIdAsync((await applications.FindByClientIdAsync(theirClient.ClientId, Cancellation))!, Cancellation));
        using var browser = await SignInAsync(factory.Tenant, isAdministrator: true);

        var response = await browser.GetAsync(factory.Tenant.Url($"Auth/Admin/Clients/Edit/{id}"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task A_tenant_administrator_cannot_open_another_tenant_s_scope_by_id()
    {
        var other = await factory.CreateTenantAsync();
        var theirScope = await factory.CreateApiScopeAsync(other);
        var id = await factory.UseAsync<IOpenIddictScopeManager, string?>(other, async scopes =>
            await scopes.GetIdAsync((await scopes.FindByNameAsync(theirScope, Cancellation))!, Cancellation));
        using var browser = await SignInAsync(factory.Tenant, isAdministrator: true);

        var response = await browser.GetAsync(factory.Tenant.Url($"Auth/Admin/Scopes/Edit/{id}"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task A_registration_link_does_nothing_in_another_tenant()
    {
        var other = await factory.CreateTenantAsync(SignUpMode.Open);
        using var browser = factory.CreateBrowser();
        var email = $"{TestData.Unique("new")}@example.test";
        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Register"),
            ("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"), ("Input.Email", email));
        var link = factory.LinkSentTo(email);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Action?token="), link);
        var replayedLink = TenantRoot(other) + link[TenantRoot(factory.Tenant).Length..];

        var opened = await browser.GetAsync(replayedLink);
        var used = await browser.PostWithTokenFromAsync(other.Url("Auth/Account/Login"), replayedLink,
            ("Input.Password", TestData.Password), ("Input.ConfirmPassword", TestData.Password));

        Assert.Contains("This link is invalid or has expired.", await opened.Content.ReadAsStringAsync(Cancellation));
        Assert.Contains("This link is invalid or has expired.", await used.Content.ReadAsStringAsync(Cancellation));
        var user = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
        Assert.Equal((false, null), (user!.EmailConfirmed, user.PasswordHash));
    }

    [Fact]
    public async Task Another_tenant_s_end_session_endpoint_does_not_return_to_a_client_of_the_first()
    {
        var other = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();
        await SignInAsync(browser, client, "openid");

        var response = await browser.GetAsync(QueryHelpers.AddQueryString(other.Url("connect/logout"), new Dictionary<string, string?>
        {
            ["client_id"] = client.ClientId,
            ["post_logout_redirect_uri"] = client.PostLogoutRedirectUri,
        }));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Null(response.Headers.Location);
    }

    private static string Absolute(string path) => $"https://localhost{path}";

    /// <summary>"/t/{slug}": the path the tenant's cookies are scoped to.</summary>
    private static string TenantRoot(TestTenant tenant) => tenant.Url("").TrimEnd('/');

    private async Task<(TestClient Mine, TestClient Theirs)> CreateClientInTwoTenantsAsync()
    {
        var other = await factory.CreateTenantAsync();
        var clientId = TestData.Unique("shared");
        return (await factory.CreateClientWithIdAsync(factory.Tenant, clientId, ClientType.Public),
            await factory.CreateClientWithIdAsync(other, clientId, ClientType.Public));
    }

    private async Task<TokenSet> SignInAsync(TestBrowser browser, TestClient client, string scope)
    {
        var user = await factory.CreateUserAsync(client.Tenant);
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, scope, pkce, user.Email!, TestData.Password);
        return await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
    }

    private async Task<TestBrowser> SignInAsync(TestTenant tenant, bool isAdministrator)
    {
        var user = await factory.CreateUserAsync(tenant, isAdministrator: isAdministrator);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        return browser;
    }

    private static async Task AssertInvalidGrantAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("\"invalid_grant\"", await response.Content.ReadAsStringAsync(Cancellation));
    }

    private static void AssertAccessDenied(HttpResponseMessage response, TestTenant tenant)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(response.Headers.Location!));
    }
}
