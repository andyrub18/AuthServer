using System.Net;
using System.Security.Claims;
using System.Text.Encodings.Web;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Authentication;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The page header's two forms, "Sign out" and the language picker, pressed on the pages that show them. An antiforgery token names
/// the user of the page it was made for, so each form must reach a page that sees the same one.
/// </summary>
public sealed class PageHeaderTests(AuthServerFactory factory, AppWithItsOwnUser app) : IClassFixture<AppWithItsOwnUser>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("Auth")]
    [InlineData("Auth/Account/ChangePassword")]
    [InlineData("Auth/Account/TwoStep")]
    [InlineData("Auth/Admin/Users")]
    public async Task Sign_out_in_the_header_ends_the_session(string path)
    {
        var tenant = factory.Tenant;
        var user = await factory.CreateUserAsync(tenant, isAdministrator: true);
        using var browser = await SignInAsync(tenant, user);

        var response = await browser.PressAsync(await LoadAsync(browser, tenant.Url(path)), "Sign out");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(0, await SessionsOfAsync(tenant, user));
        Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserSignedOut && e.SubjectId == user.Id.ToString()));
    }

    [Fact]
    public async Task Sign_out_in_the_header_after_the_session_ended_elsewhere_leads_to_the_sign_in_page()
    {
        var tenant = factory.Tenant;
        var user = await factory.CreateUserAsync(tenant);
        using var browser = await SignInAsync(tenant, user);
        var page = await LoadAsync(browser, tenant.Url("Auth/Account/ChangePassword"));
        await EndSessionsAsync(tenant, user);

        var response = await browser.PressAsync(page, "Sign out");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
    }

    [Theory]
    [InlineData("Auth")]
    [InlineData("Auth/Account/ChangePassword")]
    [InlineData("Auth/Account/Login")]
    [InlineData("Auth/Account/ForgotPassword")]
    [InlineData("Auth/Account/Action?token=not-a-token")]
    [InlineData("Auth/Account/Logout")]
    public async Task The_picker_serves_a_signed_in_user_on_every_page(string path)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = await SignInAsync(tenant, user);

        var response = await browser.PressAsync(await LoadAsync(browser, tenant.Url(path)), "Français");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(tenant.Url(path), Oidc.PathOf(response.Headers.Location!));
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.Contains("<html lang=\"fr\">", await LoadAsync(browser, tenant.Url(path)));
        Assert.Equal("fr", await LanguageOfAsync(tenant, user));
    }

    [Theory]
    [InlineData("Auth/Account/Login")]
    [InlineData("Auth/Account/Action?token=not-a-token")]
    public async Task The_picker_serves_someone_signed_out(string path)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = factory.CreateBrowser();

        var response = await browser.PressAsync(await LoadAsync(browser, tenant.Url(path)), "Français");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(tenant.Url(path), Oidc.PathOf(response.Headers.Location!));
        Assert.Contains("<html lang=\"fr\">", await LoadAsync(browser, tenant.Url(path)));
    }

    // Opened before signing in, in another tab: the form was made for nobody.
    [Fact]
    public async Task The_picker_works_on_a_page_opened_before_signing_in()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        var page = await LoadAsync(browser, tenant.Url("Auth/Account/ForgotPassword"));
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        var response = await browser.PressAsync(page, "Français");

        Assert.Equal(tenant.Url("Auth/Account/ForgotPassword"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal("fr", await LanguageOfAsync(tenant, user));
    }

    [Fact]
    public async Task The_picker_after_the_session_ended_elsewhere_leads_to_the_sign_in_page()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = await SignInAsync(tenant, user);
        var page = await LoadAsync(browser, tenant.Url("Auth"));
        await EndSessionsAsync(tenant, user);

        var response = await browser.PressAsync(page, "Français");

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
        Assert.Null(await LanguageOfAsync(tenant, user));
    }

    [Theory]
    [InlineData("https://elsewhere.test/")]
    [InlineData("//elsewhere.test/")]
    [InlineData("/\\elsewhere.test/")]
    public async Task The_picker_returns_a_signed_in_user_only_to_a_local_url(string returnUrl)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = await SignInAsync(tenant, await factory.CreateUserAsync(tenant));

        var response = await browser.PostWithTokenFromAsync(tenant.Url("Auth"), tenant.Url("Auth?handler=Language"),
            ("Language", "fr"), ("ReturnUrl", returnUrl));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
    }

    [Theory]
    [InlineData("Auth?handler=SignOut")]
    [InlineData("Auth?handler=Language")]
    [InlineData("Auth/Account/Logout")]
    [InlineData("Auth/Account/Language")]
    public async Task A_header_form_posted_without_its_token_changes_nothing(string path)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = await SignInAsync(tenant, user);

        var response = await browser.Http.PostAsync(tenant.Url(path), new FormUrlEncodedContent([KeyValuePair.Create("Language", "fr")]), Cancellation);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal(1, await SessionsOfAsync(tenant, user));
        Assert.Null(await LanguageOfAsync(tenant, user));
    }

    // Setting up an authenticator app signs the browser in, or gives it a new cookie, in the request that shows the recovery codes.
    [Theory]
    [InlineData("Français")]
    [InlineData("Sign out")]
    public async Task The_header_works_where_setting_up_an_app_at_sign_in_shows_the_recovery_codes(string button)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        await factory.RequireMfaAsync(tenant, required: true);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setup = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await LoadAsync(browser, setup));
        var codes = await browser.SubmitFormAsync(setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        await AssertHeaderWorksAsync(browser, tenant, user, codes, button);
    }

    [Theory]
    [InlineData("Français")]
    [InlineData("Sign out")]
    public async Task The_header_works_where_setting_up_an_app_on_the_account_pages_shows_the_recovery_codes(string button)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = await SignInAsync(tenant, user);
        var setup = tenant.Url("Auth/Account/TwoStepSetup");
        var (key, setupKey) = TwoStep.KeyOn(await LoadAsync(browser, setup));
        var codes = await browser.SubmitFormAsync(setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)), ("Password", TestData.Password));

        await AssertHeaderWorksAsync(browser, tenant, user, codes, button);
    }

    // It may be outside the tenant (an exception handler runs before the tenant is known), where the account page has no address.
    [Fact]
    public async Task The_error_page_offers_neither_sign_out_nor_the_console()
    {
        var email = $"{TestData.Unique("first")}@example.test";
        factory.Emails.Refuse(email);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);

        var response = await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", $"t{Guid.NewGuid():N}"[..20]), ("Input.DisplayName", "Unreachable"), ("Input.SignUp", "Closed"),
            ("Input.AdministratorEmail", email));

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var page = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains("<h1>", page);
        Assert.DoesNotContain("Sign out", page);
        Assert.DoesNotContain("Administration", page);
    }

    [Fact]
    public async Task In_an_app_that_signs_its_own_user_in_the_header_tells_that_user_from_the_session_s()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = app.CreateBrowser();

        var login = await LoadAsync(browser, tenant.Url("Auth/Account/Login"));
        var picked = await browser.PressAsync(login, "Français");
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        var pickedAgain = await browser.PressAsync(await LoadAsync(browser, tenant.Url("Auth")), "English");
        var signedOut = await browser.PressAsync(await LoadAsync(browser, tenant.Url("Auth")), "Sign out");

        Assert.DoesNotContain("Sign out", login);
        Assert.Equal(tenant.Url("Auth/Account/Login"), Oidc.PathOf(picked.Headers.Location!));
        Assert.Equal(tenant.Url("Auth"), Oidc.PathOf(pickedAgain.Headers.Location!));
        Assert.Equal("en", await LanguageOfAsync(tenant, user));
        Assert.Equal(tenant.Url("Auth/Account/Login"), Oidc.PathOf(signedOut.Headers.Location!));
        Assert.Equal(0, await SessionsOfAsync(tenant, user));
    }

    private async Task AssertHeaderWorksAsync(TestBrowser browser, TestTenant tenant, User user, HttpResponseMessage codes, string button)
    {
        var page = await codes.Content.ReadAsStringAsync(Cancellation);
        Assert.Equal(10, TwoStep.RecoveryCodesOn(page).Count);

        var response = await browser.PressAsync(page, button);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        if (button == "Sign out")
            Assert.Equal(0, await SessionsOfAsync(tenant, user));
        else
            Assert.Equal("fr", await LanguageOfAsync(tenant, user));
    }

    private async Task<TestBrowser> SignInAsync(TestTenant tenant, User user)
    {
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        return browser;
    }

    private static Task<string> LoadAsync(TestBrowser browser, string url) => browser.Http.GetStringAsync(url, Cancellation);

    private Task<int> SessionsOfAsync(TestTenant tenant, User user) =>
        factory.UseAsync<AuthServerDbContext, int>(tenant, db => db.Sessions.CountAsync(session => session.UserId == user.Id, Cancellation));

    private Task<int> EndSessionsAsync(TestTenant tenant, User user) =>
        factory.UseAsync<AuthServerDbContext, int>(tenant, db => db.Sessions.Where(session => session.UserId == user.Id).ExecuteDeleteAsync(Cancellation));

    private Task<string?> LanguageOfAsync(TestTenant tenant, User user) =>
        factory.UseAsync<AuthServerDbContext, string?>(tenant, db =>
            db.Users.Where(candidate => candidate.Id == user.Id).Select(candidate => candidate.Language).SingleAsync(Cancellation));
}

/// <summary>
/// An app that embeds AuthServer and signs every request in as a user of its own, through its default scheme. Its user has a <c>sid</c>,
/// as after a sign-in with OpenID Connect.
/// </summary>
public sealed class AppWithItsOwnUser(AuthServerFactory factory) : EmbeddingApp(factory)
{
    private const string OwnScheme = "TheAppsOwn";

    protected override void ConfigureServices(IServiceCollection services) =>
        services.AddAuthentication(OwnScheme).AddScheme<AuthenticationSchemeOptions, Handler>(OwnScheme, null);

    private sealed class Handler(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            var identity = new ClaimsIdentity([new("sub", "the-app-s-user"), new("sid", "0d5ad1f2-5f0e-4c0b-9c53-0d6d6f3f7a11")], OwnScheme);
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), OwnScheme)));
        }
    }
}
