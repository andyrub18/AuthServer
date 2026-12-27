using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests;

/// <summary>Sessions live on the server (ADR-0002): the cookie only names one, and it works while its row does.</summary>
public sealed partial class SessionTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string AccountPage => factory.Tenant.Url("Auth");

    [Fact]
    public async Task A_signed_in_user_gets_a_code_without_signing_in_again()
    {
        var (browser, client, _) = await SignInThroughClientAsync();
        using var _ = browser;

        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));

        Oidc.CodeFrom(response, client);
    }

    [Fact]
    public async Task Signing_in_opens_a_server_session_named_in_the_identity_token()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();

        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"openid {api}", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        var session = Assert.Single(await SessionsOfAsync(user));
        Assert.Contains("pwd", session.AuthenticationMethods);
        var identityToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.IdentityToken!, audience: client.ClientId);
        Assert.Equal(session.Id.ToString(), identityToken.GetClaim("sid").Value);
        Assert.Equal(session.CreatedAt.ToUnixTimeSeconds(), identityToken.GetPayloadValue<long>("auth_time"));
        var accessToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.AccessToken, audience: api);
        Assert.False(accessToken.TryGetClaim("sid", out _));
    }

    [Fact]
    public async Task Signing_out_on_the_account_page_ends_the_session_for_clients()
    {
        var (browser, client, user) = await SignInThroughClientAsync();
        using var _ = browser;

        var signOut = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));
        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);

        Assert.Empty(await SessionsOfAsync(user));
        await AssertSignedOutAsync(browser, client);
    }

    [Fact]
    public async Task The_end_session_endpoint_ends_the_session_and_returns_to_the_client()
    {
        var (browser, client, user) = await SignInThroughClientAsync();
        using var _ = browser;

        var url = QueryHelpers.AddQueryString(client.Tenant.Url("connect/logout"), new Dictionary<string, string?>
        {
            ["client_id"] = client.ClientId,
            ["post_logout_redirect_uri"] = client.PostLogoutRedirectUri,
        });
        var response = await browser.GetAsync(url);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(client.PostLogoutRedirectUri, response.Headers.Location!.ToString());
        Assert.Empty(await SessionsOfAsync(user));
        await AssertSignedOutAsync(browser, client);
    }

    [Fact]
    public async Task Signing_out_leaves_the_host_app_s_own_cookies_alone()
    {
        // The factory registers Identity's external and two-factor cookie schemes, as an app that embeds AuthServer might.
        var (browser, client, _) = await SignInThroughClientAsync();
        using var _ = browser;

        var page = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));
        var (secondBrowser, _, _) = await SignInThroughClientAsync();
        using var __ = secondBrowser;
        var endpoint = await secondBrowser.GetAsync(client.Tenant.Url("connect/logout"));

        foreach (var response in new[] { page, endpoint })
        {
            var cleared = response.Headers.TryGetValues("Set-Cookie", out var cookies) ? cookies.ToList() : [];
            Assert.Contains(cleared, cookie => cookie.StartsWith(".AuthServer.Session", StringComparison.Ordinal));
            Assert.DoesNotContain(cleared, cookie => cookie.StartsWith(".AspNetCore.Identity.", StringComparison.Ordinal));
        }
    }

    [Fact]
    public async Task A_session_deleted_on_the_server_signs_the_browser_out_at_once()
    {
        var (browser, user) = await SignInAsync();
        using var _ = browser;
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(AccountPage)).StatusCode);

        await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db =>
            db.Sessions.Where(session => session.UserId == user.Id).ExecuteDeleteAsync(Cancellation));

        await AssertSentToLoginAsync(browser);
    }

    [Fact]
    public async Task A_copy_of_the_cookie_stops_working_once_its_session_signs_out()
    {
        var (browser, _) = await SignInAsync();
        using var _ = browser;
        using var copy = factory.CreateBrowser();
        foreach (Cookie cookie in browser.Cookies.GetAllCookies())
            copy.Cookies.Add(new Cookie(cookie.Name, cookie.Value, cookie.Path, cookie.Domain) { Secure = true, HttpOnly = true });
        Assert.Equal(HttpStatusCode.OK, (await copy.GetAsync(AccountPage)).StatusCode);

        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));

        await AssertSentToLoginAsync(copy);
    }

    [Fact]
    public async Task An_expired_session_is_refused()
    {
        var (browser, user) = await SignInAsync();
        using var _ = browser;

        await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db => db.Sessions
            .Where(session => session.UserId == user.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(session => session.LastSeenAt, DateTimeOffset.UtcNow.AddHours(-8).AddSeconds(-1)), Cancellation));

        await AssertSentToLoginAsync(browser);
    }

    [Fact]
    public async Task A_new_security_stamp_signs_the_browser_out_and_ends_its_session()
    {
        // What a password change or reset does: the stamp changes while the session's row is still there.
        var (browser, user) = await SignInAsync();
        using var _ = browser;

        await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
            await users.UpdateSecurityStampAsync((await users.FindByIdAsync(user.Id.ToString()))!));

        await AssertSentToLoginAsync(browser);
        Assert.Empty(await SessionsOfAsync(user));
    }

    [Fact]
    public async Task Signing_in_again_replaces_the_browser_s_session()
    {
        var (browser, user) = await SignInAsync();
        using var _ = browser;
        var first = Assert.Single(await SessionsOfAsync(user));

        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var second = Assert.Single(await SessionsOfAsync(user));
        Assert.NotEqual(first.Id, second.Id);
    }

    [Fact]
    public async Task A_session_keeps_working_after_the_security_stamp_check_refreshes_its_cookie()
    {
        // The factory checks the stamp on every request: each one reissues the cookie, which must still name the session.
        var (browser, user) = await SignInAsync();
        using var _ = browser;

        for (var request = 0; request < 3; request++)
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(AccountPage)).StatusCode);

        Assert.Single(await SessionsOfAsync(user));
    }

    [Fact]
    public async Task The_account_page_lists_the_user_s_sessions()
    {
        var (browser, user) = await SignInAsync();
        using var _ = browser;
        using var other = factory.CreateBrowser();
        await other.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var page = await (await browser.GetAsync(AccountPage)).Content.ReadAsStringAsync(Cancellation);

        Assert.Equal(2, SessionRow().Count(page));
        Assert.Single(Regex.Matches(page, "This browser"));
    }

    [Fact]
    public async Task Signing_out_everywhere_ends_every_session_and_refresh_token()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var app = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(app, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(app.Http, client, code, pkce);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var response = await browser.PostWithTokenFromAsync(AccountPage, $"{AccountPage}?handler=SignOutEverywhere");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(await SessionsOfAsync(user));
        await AssertSentToLoginAsync(browser);
        await AssertSentToLoginAsync(app);
        var refresh = await Oidc.PostTokenRequestAsync(app.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Contains("\"invalid_grant\"", await refresh.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task An_administrator_can_sign_a_user_out_everywhere()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        using var administrator = await SignInAsAdministratorAsync(factory.Tenant);
        var users = factory.Tenant.Url("Auth/Admin/Users");

        var response = await administrator.PostWithTokenFromAsync(users, $"{users}?handler=EndSessions&userId={user.Id}");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Empty(await SessionsOfAsync(user));
        await AssertSentToLoginAsync(browser);
        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Contains("\"invalid_grant\"", await refresh.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task Only_an_administrator_of_the_user_s_tenant_can_end_their_sessions()
    {
        var (browser, user) = await SignInAsync();
        using var _ = browser;
        var endSessions = $"Auth/Admin/Users?handler=EndSessions&userId={user.Id}";

        using var regularUser = (await SignInAsync()).Browser;
        var asRegularUser = await regularUser.PostWithTokenFromAsync(AccountPage, factory.Tenant.Url(endSessions));
        Assert.Equal(HttpStatusCode.Redirect, asRegularUser.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(asRegularUser.Headers.Location!));

        var other = await factory.CreateTenantAsync();
        using var otherAdministrator = await SignInAsAdministratorAsync(other);
        var asOtherAdministrator = await otherAdministrator.PostWithTokenFromAsync(other.Url("Auth/Admin/Users"), other.Url(endSessions));
        Assert.Equal(HttpStatusCode.NotFound, asOtherAdministrator.StatusCode);

        Assert.Single(await SessionsOfAsync(user));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(AccountPage)).StatusCode);
    }

    private async Task<(TestBrowser Browser, User User)> SignInAsync()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        return (browser, user);
    }

    private async Task<(TestBrowser Browser, TestClient Client, User User)> SignInThroughClientAsync()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var browser = factory.CreateBrowser();

        await Oidc.SignInAndGetCodeAsync(browser, client, "openid", Pkce.Create(), user.Email!, TestData.Password);
        return (browser, client, user);
    }

    private async Task<TestBrowser> SignInAsAdministratorAsync(TestTenant tenant)
    {
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return browser;
    }

    private Task<List<Session>> SessionsOfAsync(User user) =>
        factory.UseAsync<AuthServerDbContext, List<Session>>(factory.Tenant, db =>
            db.Sessions.AsNoTracking().Where(session => session.UserId == user.Id).ToListAsync(Cancellation));

    private async Task AssertSentToLoginAsync(TestBrowser browser)
    {
        var response = await browser.GetAsync(AccountPage);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
    }

    /// <summary>With prompt=none, the server must not issue a code once the session is gone.</summary>
    private static async Task AssertSignedOutAsync(TestBrowser browser, TestClient client)
    {
        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));

        var parameters = Oidc.RedirectParameters(response, client);
        Assert.Equal("login_required", parameters["error"]);
        Assert.False(parameters.ContainsKey("code"));
    }

    /// <summary>A row of the account page's session table: when it was opened, and when it was last used.</summary>
    [GeneratedRegex(@"<td>\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC</td>\s*<td>\d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC</td>")]
    private static partial Regex SessionRow();
}
