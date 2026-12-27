using System.Net;
using System.Text.Json;
using AuthServer.Core;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0029: each tenant's sessions and tokens last as long as it says, else as long as the server does, and a limit made shorter counts
/// for the sessions already open and the refresh tokens already issued.
/// </summary>
public sealed class TenantLifetimesTests(AuthServerFactory factory)
{
    private const string NewPassword = "another long passphrase to type";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_session_unused_for_too_long_ends_by_its_own_tenant_s_limit()
    {
        var strict = await factory.CreateTenantAsync();
        await SetAsync(strict, own => own with { SessionIdle = TimeSpan.FromHours(2) });
        var (strictBrowser, strictUser) = await SignInAsync(strict);
        var (browser, user) = await SignInAsync(factory.Tenant);
        using var _ = strictBrowser;
        using var __ = browser;

        await AgeAsync(strict, strictUser, opened: TimeSpan.FromHours(4), used: TimeSpan.FromHours(3));
        await AgeAsync(factory.Tenant, user, opened: TimeSpan.FromHours(4), used: TimeSpan.FromHours(3));

        Assert.False(await IsSignedInAsync(strictBrowser, strict));
        Assert.True(await IsSignedInAsync(browser, factory.Tenant));
    }

    [Fact]
    public async Task A_session_in_constant_use_ends_at_its_maximum()
    {
        var tenant = await factory.CreateTenantAsync();
        var (browser, user) = await SignInAsync(tenant);
        using var _ = browser;

        // The server's: a day from the sign-in.
        await AgeAsync(tenant, user, opened: TimeSpan.FromMinutes((23 * 60) + 55), used: TimeSpan.Zero);
        Assert.True(await IsSignedInAsync(browser, tenant));
        await AgeAsync(tenant, user, opened: TimeSpan.FromMinutes((24 * 60) + 1), used: TimeSpan.Zero);

        Assert.False(await IsSignedInAsync(browser, tenant));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_limit_made_shorter_ends_open_sessions_for_good_even_one_unused_since(bool unused)
    {
        var tenant = await factory.CreateTenantAsync();
        await SetAsync(tenant, own => own with { SessionIdle = TimeSpan.FromDays(2), SessionMax = TimeSpan.FromDays(20) });
        var (browser, user) = await SignInAsync(tenant);
        using var _ = browser;
        using var copy = CopyOf(browser);
        await AgeAsync(tenant, user, opened: TimeSpan.FromDays(3), used: unused ? TimeSpan.FromHours(5) : TimeSpan.Zero);

        // It's within the limits it was opened under, and nobody has used it since they changed.
        await SetAsync(tenant, own => unused
            ? own with { SessionIdle = TimeSpan.FromHours(1) }
            : own with { SessionMax = TimeSpan.FromDays(2) });
        Assert.False(await IsSignedInAsync(browser, tenant));

        // Longer again: the copy of its cookie names a session that is gone.
        await SetAsync(tenant, own => own with { SessionIdle = TimeSpan.FromDays(10), SessionMax = TimeSpan.FromDays(20) });
        Assert.False(await IsSignedInAsync(copy, tenant));
        Assert.Equal(0, await factory.UseAsync<AuthServerDbContext, int>(tenant, db => db.Sessions.CountAsync(Cancellation)));
    }

    [Fact]
    public async Task A_session_lasts_longer_than_the_server_s_limits_where_the_tenant_says_so_its_cookie_included()
    {
        var clock = new MovedClock();
        await using var server = ServerWith(clock);
        var tenant = await factory.CreateTenantAsync();
        await SetAsync(tenant, own => own with { SessionIdle = TimeSpan.FromDays(10), SessionMax = TimeSpan.FromDays(20) });
        var user = await factory.CreateUserAsync(tenant);
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        foreach (var days in new[] { 9, 18 })
        {
            clock.Ahead = TimeSpan.FromDays(days);
            Assert.True(await IsSignedInAsync(browser, tenant));
        }

        clock.Ahead = TimeSpan.FromDays(20) + TimeSpan.FromMinutes(1);
        Assert.False(await IsSignedInAsync(browser, tenant));
    }

    [Fact]
    public async Task The_lists_and_counts_leave_out_sessions_past_the_limits_of_now()
    {
        var tenant = await factory.CreateTenantAsync();
        var (browser, user) = await SignInAsync(tenant);
        using var _ = browser;
        await AgeAsync(tenant, user, opened: TimeSpan.FromHours(4), used: TimeSpan.FromHours(3));
        var before = await ActiveAsync(tenant, user);

        await SetAsync(tenant, own => own with { SessionIdle = TimeSpan.FromHours(2) });

        Assert.Equal((1, 1), before);
        Assert.Equal((0, 0), await ActiveAsync(tenant, user));
    }

    [Theory]
    [InlineData(9, 9)]
    [InlineData(25, 0)]
    public async Task Signing_in_clears_the_user_s_sessions_past_either_limit(int openedHoursAgo, int usedHoursAgo)
    {
        var tenant = await factory.CreateTenantAsync();
        var (browser, user) = await SignInAsync(tenant);
        using var _ = browser;
        await AgeAsync(tenant, user, opened: TimeSpan.FromHours(openedHoursAgo), used: TimeSpan.FromHours(usedHoursAgo));
        using var elsewhere = factory.CreateBrowser();

        await elsewhere.SignInAsync(tenant, user.Email!, TestData.Password);

        Assert.Equal(1, await factory.UseAsync<AuthServerDbContext, int>(tenant, db => db.Sessions.CountAsync(Cancellation)));
    }

    [Fact]
    public async Task Access_tokens_last_as_long_as_their_tenant_says_users_and_service_clients_alike()
    {
        var tenant = await factory.CreateTenantAsync();
        await SetAsync(tenant, own => own with { AccessToken = TimeSpan.FromMinutes(10) });

        Assert.Equal((600, 600), await AccessTokenSecondsAsync(tenant));
        Assert.Equal((3600, 3600), await AccessTokenSecondsAsync(factory.Tenant));
    }

    [Fact]
    public async Task An_app_that_keeps_refreshing_stops_at_the_maximum_after_the_sign_in_with_its_last_access_token()
    {
        var clock = new MovedClock();
        await using var server = ServerWith(clock);
        var tenant = await factory.CreateTenantAsync();
        await SetAsync(tenant, own => own with { RefreshTokenIdle = TimeSpan.FromDays(2), RefreshTokenMax = TimeSpan.FromDays(5) });
        using var app = await AppAsync(server, tenant);

        foreach (var hours in new[] { 40, 80 })
        {
            clock.Ahead = TimeSpan.FromHours(hours);
            Assert.InRange((await app.RefreshAsync()).GetProperty("expires_in").GetInt32(), 3590, 3600);
        }

        // 20 minutes before the end: the new access token stops there too.
        clock.Ahead = TimeSpan.FromDays(5) - TimeSpan.FromMinutes(20);
        Assert.InRange((await app.RefreshAsync()).GetProperty("expires_in").GetInt32(), 1000, 1200);

        clock.Ahead = TimeSpan.FromDays(5) + TimeSpan.FromMinutes(1);
        await app.AssertRefusedAsync();
    }

    [Fact]
    public async Task A_refresh_token_lasts_longer_than_the_server_s_limit_where_the_tenant_says_so()
    {
        var clock = new MovedClock();
        await using var server = ServerWith(clock);
        var tenant = await factory.CreateTenantAsync();
        await SetAsync(tenant, own => own with { RefreshTokenIdle = TimeSpan.FromDays(40) });
        using var app = await AppAsync(server, tenant);
        using var other = await AppAsync(server, factory.Tenant);

        clock.Ahead = TimeSpan.FromDays(30);

        await app.RefreshAsync();
        await other.AssertRefusedAsync();
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_refresh_limit_made_shorter_refuses_a_token_issued_before_it(bool unused)
    {
        var clock = new MovedClock();
        await using var server = ServerWith(clock);
        var tenant = await factory.CreateTenantAsync();
        using var app = await AppAsync(server, tenant);
        using var untouched = await AppAsync(server, factory.Tenant);

        // Three days after the sign-in: for one, three days unused; for the other, used just now.
        clock.Ahead = TimeSpan.FromDays(3);
        if (!unused)
            await app.RefreshAsync();
        await SetAsync(tenant, own => unused
            ? own with { RefreshTokenIdle = TimeSpan.FromDays(2) }
            : own with { RefreshTokenIdle = TimeSpan.FromDays(2), RefreshTokenMax = TimeSpan.FromDays(2) });

        await app.AssertRefusedAsync();
        await untouched.RefreshAsync();
    }

    [Theory]
    [InlineData(4, true)]
    [InlineData(6, false)]
    public async Task A_code_used_past_the_maximum_after_the_sign_in_gives_no_tokens(int minutes, bool accepted)
    {
        var clock = new MovedClock();
        await using var server = ServerWith(clock);
        var tenant = await factory.CreateTenantAsync();
        var shortest = Lifetimes.Lowest;
        await SetAsync(tenant, _ => new TenantLifetimes
        {
            SessionIdle = shortest,
            SessionMax = shortest,
            AccessToken = shortest,
            RefreshTokenIdle = shortest,
            RefreshTokenMax = shortest,
        });
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        // Its own five minutes start now, two after the sign-in: it's still good when the maximum is past.
        clock.Ahead = TimeSpan.FromMinutes(2);
        var pkce = Pkce.Create();
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client);
        clock.Ahead = TimeSpan.FromMinutes(minutes);
        using var answer = await Oidc.PostTokenRequestAsync(browser.Http, client,
            ("grant_type", "authorization_code"), ("code", code), ("redirect_uri", client.RedirectUri), ("code_verifier", pkce.Verifier));

        Assert.Equal(accepted ? HttpStatusCode.OK : HttpStatusCode.BadRequest, answer.StatusCode);
        if (!accepted)
            Assert.Contains("\"invalid_grant\"", await answer.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task Changing_the_password_moves_neither_maximum_since_only_a_sign_in_does()
    {
        var clock = new MovedClock();
        await using var server = ServerWith(clock);
        var tenant = await factory.CreateTenantAsync();
        await SetAsync(tenant, own => own with { RefreshTokenIdle = TimeSpan.FromHours(20), RefreshTokenMax = TimeSpan.FromHours(24) });
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        clock.Ahead = TimeSpan.FromHours(7);
        var changed = await browser.SubmitFormAsync(tenant.Url("Auth/Account/ChangePassword"),
            ("Input.CurrentPassword", TestData.Password), ("Input.NewPassword", NewPassword), ("Input.ConfirmPassword", NewPassword));
        Assert.Equal(HttpStatusCode.Redirect, changed.StatusCode);

        // An app that gets its tokens in the session kept: they stop a day after the sign-in, 17 hours after the change.
        var pkce = Pkce.Create();
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client);
        using var app = new App(browser, client, (await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce)).RefreshToken!);
        foreach (var hours in new[] { 14, 21 })
        {
            clock.Ahead = TimeSpan.FromHours(hours);
            Assert.True(await IsSignedInAsync(browser, tenant));
        }

        await app.RefreshAsync();
        clock.Ahead = TimeSpan.FromHours(24) + TimeSpan.FromMinutes(1);
        await app.AssertRefusedAsync();
        Assert.False(await IsSignedInAsync(browser, tenant));
    }

    [Fact]
    public async Task Two_changes_at_once_are_both_kept_and_recorded()
    {
        var tenant = await factory.CreateTenantAsync();

        // Both wait for the tenant's row, so neither has seen what the other changes.
        await factory.QueueOnTenantAsync(tenant.Id,
            () => SetAsync(tenant, own => own with { SessionMax = TimeSpan.FromHours(10) }),
            () => factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(AccentColor: "#123456")));

        var settings = await factory.UseAsync<TenantSettingsService, TenantSettings>(tenant, service => service.GetAsync(Cancellation));
        Assert.Equal((TimeSpan.FromHours(10), "#123456"), (settings.Lifetimes.SessionMax, settings.AccentColor));
        var events = await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged);
        Assert.Equal(["accent_color", "session_max"], events.Select(e => AuditService.DataOf(e)["fields"]).Order());
    }

    [Fact]
    public async Task Two_changes_at_once_that_don_t_fit_together_leave_the_first()
    {
        var tenant = await factory.CreateTenantAsync();
        AdminResult? second = null;

        // Each fits the settings from before; together, a session unused for 6 hours would outlast its maximum of 5.
        await factory.QueueOnTenantAsync(tenant.Id,
            () => SetAsync(tenant, own => own with { SessionIdle = TimeSpan.FromHours(1), SessionMax = TimeSpan.FromHours(5) }),
            async () => second = await factory.UseAsync<TenantSettingsService, AdminResult>(tenant, service => service.UpdateAsync(
                new TenantSettingsChange(Lifetimes: own => own with { SessionIdle = TimeSpan.FromHours(6) }), Cancellation)));

        Assert.False(second!.Succeeded);
        var saved = await factory.UseAsync<TenantSettingsService, TenantSettings>(tenant, service => service.GetAsync(Cancellation));
        Assert.Equal((TimeSpan.FromHours(1), TimeSpan.FromHours(5)), (saved.Lifetimes.SessionIdle, saved.Lifetimes.SessionMax));
    }

    private Task SetAsync(TestTenant tenant, Func<TenantLifetimes, TenantLifetimes> lifetimes) =>
        factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(Lifetimes: lifetimes));

    private WebApplicationFactory<Program> ServerWith(MovedClock clock) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));

    private async Task<(TestBrowser Browser, User User)> SignInAsync(TestTenant tenant)
    {
        var user = await factory.CreateUserAsync(tenant);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        return (browser, user);
    }

    /// <summary>As if the user's session had been opened and last used this long ago.</summary>
    private async Task AgeAsync(TestTenant tenant, User user, TimeSpan opened, TimeSpan used)
    {
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(1, await factory.UseAsync<AuthServerDbContext, int>(tenant, db => db.Sessions
            .Where(session => session.UserId == user.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(session => session.CreatedAt, now - opened).SetProperty(session => session.LastSeenAt, now - used),
                Cancellation)));
    }

    private static async Task<bool> IsSignedInAsync(TestBrowser browser, TestTenant tenant)
    {
        var response = await browser.GetAsync(tenant.Url("Auth"));
        if (response.StatusCode == HttpStatusCode.OK)
            return true;

        Assert.StartsWith(tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
        return false;
    }

    private TestBrowser CopyOf(TestBrowser browser)
    {
        var copy = factory.CreateBrowser();
        foreach (Cookie cookie in browser.Cookies.GetAllCookies())
            copy.Cookies.Add(new Cookie(cookie.Name, cookie.Value, cookie.Path, cookie.Domain) { Secure = true, HttpOnly = true });
        return copy;
    }

    private async Task<(int Listed, int Counted)> ActiveAsync(TestTenant tenant, User user) =>
        await factory.UseAsync<Core.Sessions.SessionService, (int, int)>(tenant, async sessions =>
            ((await sessions.ListActiveAsync(user.Id, Cancellation)).Count,
                (await sessions.CountActiveAsync([user.Id], Cancellation)).GetValueOrDefault(user.Id)));

    /// <summary>How long a user's access token and a service client's last, as an API reads them.</summary>
    private async Task<(int User, int ServiceClient)> AccessTokenSecondsAsync(TestTenant tenant)
    {
        var api = await factory.CreateApiScopeAsync(tenant);
        var client = await factory.CreateClientAsync(tenant, ClientType.Public, api);
        var service = await factory.CreateServiceClientAsync(tenant, api);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"openid {api}", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        return (await SecondsAsync(tokens.AccessToken), await SecondsAsync(await Oidc.ClientCredentialsAsync(browser.Http, service, api)));

        async Task<int> SecondsAsync(string token)
        {
            var read = await Oidc.ValidateAsync(browser.Http, tenant, token, api);
            return (int)(read.ValidTo - read.IssuedAt).TotalSeconds;
        }
    }

    private async Task<App> AppAsync(WebApplicationFactory<Program> server, TestTenant tenant)
    {
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant);
        var browser = AuthServerFactory.CreateBrowser(server);
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        return new App(browser, client, (await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce)).RefreshToken!);
    }

    /// <summary>An app its user signed in to, which keeps its latest refresh token.</summary>
    private sealed class App(TestBrowser browser, TestClient client, string refreshToken) : IDisposable
    {
        private string _refreshToken = refreshToken;

        public async Task<JsonElement> RefreshAsync()
        {
            using var response = await SendAsync();
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var tokens = (await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync(Cancellation), cancellationToken: Cancellation)).RootElement;
            _refreshToken = tokens.GetProperty("refresh_token").GetString()!;
            return tokens;
        }

        public async Task AssertRefusedAsync()
        {
            using var response = await SendAsync();
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            Assert.Contains("\"invalid_grant\"", await response.Content.ReadAsStringAsync(Cancellation));
        }

        public void Dispose() => browser.Dispose();

        private Task<HttpResponseMessage> SendAsync() =>
            Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", _refreshToken));
    }
}
