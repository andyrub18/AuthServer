using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0016: a user page speaks the first of these that its tenant enables: the language picked on a page (its cookie), the
/// <c>ui_locales</c> of the authorization request it serves, the signed-in user's language, <c>Accept-Language</c>, and the
/// tenant's default. The picker is a POST that returns to a local URL only.
/// </summary>
public sealed partial class PageLanguageTests(AuthServerFactory factory)
{
    private const string CookieName = "AuthServer.Language";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_tenant_with_english_alone_speaks_english_and_offers_no_picker()
    {
        var tenant = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        var page = await GetAsync(browser, tenant.Url("Auth/Account/Login"), acceptLanguage: "fr, ht");

        Assert.Equal("en", LanguageOf(page));
        Assert.Contains("Sign in", page);
        Assert.DoesNotContain(tenant.Url("Auth/Account/Language"), page);
    }

    [Fact]
    public async Task Without_a_hint_a_page_speaks_the_tenant_s_default_and_offers_its_languages()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("fr", "en", "fr");
        using var browser = factory.CreateBrowser();

        var page = await GetAsync(browser, tenant.Url("Auth/Account/Login"));

        Assert.Equal("fr", LanguageOf(page));
        Assert.Contains("Connexion", page);
        Assert.Contains($"action=\"{tenant.Url("Auth/Account/Language")}\"", page);
        Assert.Contains("<button type=\"submit\" name=\"Language\" value=\"en\" lang=\"en\" class=\"link\">English</button>", page);
        Assert.Contains("<span lang=\"fr\" aria-current=\"true\">", page);
    }

    [Fact]
    public async Task Accept_language_gives_the_enabled_language_the_browser_prefers()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr", "ht");
        using var browser = factory.CreateBrowser();

        var page = await GetAsync(browser, tenant.Url("Auth/Account/Login"), acceptLanguage: "es;q=1, fr;q=0.5, ht-HT;q=0.8, en;q=0");

        Assert.Equal("ht", LanguageOf(page));
        Assert.Contains("Konekte", page);
    }

    [Fact]
    public async Task A_signed_in_user_s_language_comes_before_accept_language()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr", "ht");
        var user = await factory.CreateUserAsync(tenant, language: "fr-CA");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        var page = await GetAsync(browser, tenant.Url("Auth/"), acceptLanguage: "ht");

        Assert.Equal("fr", LanguageOf(page));
    }

    [Fact]
    public async Task The_authorization_request_s_ui_locales_come_before_the_user_s_language_and_accept_language()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr", "ht");
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant, language: "fr");
        using var browser = factory.CreateBrowser();
        browser.Http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("fr");

        // In the client's order, skipping what the tenant doesn't enable.
        var authorize = QueryHelpers.AddQueryString(Oidc.AuthorizeUrl(client, "openid", Pkce.Create()), "ui_locales", "es ht fr");
        var login = Oidc.PathOf((await browser.GetAsync(authorize)).Headers.Location!);
        var shown = await ReadAsync(await browser.GetAsync(login));
        var refused = await ReadAsync(await browser.SubmitFormAsync(login, ("Input.Email", user.Email!), ("Input.Password", "wrong")));

        Assert.Equal("ht", LanguageOf(shown));
        Assert.Equal("ht", LanguageOf(refused));
    }

    [Fact]
    public async Task A_signed_in_user_asked_to_sign_in_again_gets_the_authorization_request_s_ui_locales_before_their_own()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr", "ht");
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant, language: "fr");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        var authorize = Oidc.AuthorizeUrl(client, "openid", Pkce.Create());
        authorize = QueryHelpers.AddQueryString(authorize, new Dictionary<string, string?> { ["ui_locales"] = "ht", ["prompt"] = "login" });
        var login = Oidc.PathOf((await browser.GetAsync(authorize)).Headers.Location!);
        var page = await ReadAsync(await browser.GetAsync(login));

        Assert.Contains("ui_locales=ht", Uri.UnescapeDataString(login), StringComparison.Ordinal);
        Assert.Equal("ht", LanguageOf(page));
    }

    [Theory]
    [InlineData("/t/{other}/connect/authorize?ui_locales=fr")]
    [InlineData("/t/{slug}/connect/authorize/x?ui_locales=fr")]
    [InlineData("/t/{slug}/Auth/?ui_locales=fr")]
    [InlineData("https://elsewhere.test/t/{slug}/connect/authorize?ui_locales=fr")]
    [InlineData("//elsewhere.test/t/{slug}/connect/authorize?ui_locales=fr")]
    public async Task Ui_locales_count_only_in_the_tenant_s_own_authorization_request(string returnUrl)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var other = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = factory.CreateBrowser();
        var url = returnUrl.Replace("{slug}", tenant.Slug, StringComparison.Ordinal).Replace("{other}", other.Slug, StringComparison.Ordinal);

        var page = await GetAsync(browser, QueryHelpers.AddQueryString(tenant.Url("Auth/Account/Login"), "ReturnUrl", url));

        Assert.Equal("en", LanguageOf(page));
    }

    [Fact]
    public async Task A_picked_language_comes_before_every_other_hint()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr", "ht");
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant, language: "fr");
        using var browser = factory.CreateBrowser();
        browser.Http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("fr");
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        await PickAsync(browser, tenant, "ht");

        var authorize = QueryHelpers.AddQueryString(Oidc.AuthorizeUrl(client, "openid", Pkce.Create()), "ui_locales", "fr");
        var login = QueryHelpers.AddQueryString(tenant.Url("Auth/Account/Login"), "ReturnUrl", authorize);

        Assert.Equal("ht", LanguageOf(await GetAsync(browser, login)));
        Assert.Equal("ht", LanguageOf(await GetAsync(browser, tenant.Url("Auth/"))));
    }

    [Fact]
    public async Task The_picker_keeps_the_tag_in_a_cookie_under_the_tenant_s_path_for_a_year_and_returns_to_the_page()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = factory.CreateBrowser();
        var back = tenant.Url("Auth/Account/ForgotPassword?x=1");

        var response = await PickAsync(browser, tenant, "fr", back);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(back, Oidc.PathOf(response.Headers.Location!));
        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"), value => value.StartsWith(CookieName + "=", StringComparison.Ordinal));
        var parts = cookie.Split(';', StringSplitOptions.TrimEntries).Select(part => part.ToLowerInvariant()).ToList();
        Assert.Equal(CookieName.ToLowerInvariant() + "=fr", parts[0]);
        Assert.Contains($"path=/t/{tenant.Slug}/", parts);
        Assert.Contains("max-age=31536000", parts);
        Assert.Contains("secure", parts);
        Assert.Contains("httponly", parts);
        Assert.Contains("samesite=lax", parts);
        Assert.Equal("fr", LanguageOf(await GetAsync(browser, back)));
    }

    [Fact]
    public async Task The_picker_s_answer_is_neither_kept_nor_passed_on_since_it_may_hold_a_link_s_token()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = factory.CreateBrowser();

        var response = await PickAsync(browser, tenant, "fr", tenant.Url("Auth/Account/Action?token=a-secret"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
    }

    [Theory]
    [InlineData("https://elsewhere.test/")]
    [InlineData("//elsewhere.test/")]
    [InlineData("/\\elsewhere.test/")]
    public async Task The_picker_returns_only_to_a_local_url(string returnUrl)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = factory.CreateBrowser();

        var response = await PickAsync(browser, tenant, "fr", returnUrl);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task The_picker_s_page_has_no_get()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        using var browser = factory.CreateBrowser();

        var response = await browser.GetAsync(tenant.Url("Auth/Account/Language?Language=fr"));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.False(response.Headers.Contains("Set-Cookie") && response.Headers.GetValues("Set-Cookie").Any(value => value.StartsWith(CookieName, StringComparison.Ordinal)));
    }

    [Fact]
    public async Task A_language_the_tenant_doesn_t_enable_is_ignored_from_every_source()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant, language: "ht");
        using var browser = factory.CreateBrowser();
        browser.Http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("ht");
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        var picked = await PickAsync(browser, tenant, "ht");
        browser.Cookies.Add(new Uri("https://localhost"), new Cookie(CookieName, "ht", $"/t/{tenant.Slug}/"));
        var authorize = QueryHelpers.AddQueryString(Oidc.AuthorizeUrl(client, "openid", Pkce.Create()), "ui_locales", "ht");
        var page = await GetAsync(browser, QueryHelpers.AddQueryString(tenant.Url("Auth/Account/Login"), "ReturnUrl", authorize));

        Assert.False(picked.Headers.TryGetValues("Set-Cookie", out var cookies) && cookies.Any(value => value.StartsWith(CookieName, StringComparison.Ordinal)));
        Assert.Equal("en", LanguageOf(page));
        Assert.Equal("ht", (await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindAsync(user.Id)))!.Language);
    }

    [Fact]
    public async Task Picking_a_language_when_signed_in_saves_it_as_the_user_s_own_change()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        await PickAsync(browser, tenant, "fr");
        await PickAsync(browser, tenant, "fr");

        Assert.Equal("fr", (await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindAsync(user.Id)))!.Language);
        var updated = Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserUpdated && e.SubjectId == user.Id.ToString()));
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (updated.ActorType, updated.ActorId));
        Assert.Equal("language", AuditService.DataOf(updated)["fields"]);
    }

    [Fact]
    public async Task Picking_a_language_when_signed_out_saves_nothing_but_the_cookie()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();

        await PickAsync(browser, tenant, "fr");

        Assert.Null((await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindAsync(user.Id)))!.Language);
        Assert.Empty(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserUpdated));
    }

    [Fact]
    public async Task Validation_messages_and_durations_are_in_the_page_s_language()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("fr", "en", "fr");
        using var browser = factory.CreateBrowser();

        var refused = await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Account/Login"), ("Input.Email", ""), ("Input.Password", "")));
        var asked = await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", $"{TestData.Unique("nobody")}@example.test")));

        Assert.Contains("Remplissez ce champ.", refused);
        Assert.Contains("Le lien est valable pendant 1 heure.", asked);
    }

    [Fact]
    public async Task Discovery_lists_the_tenant_s_languages()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("ht", "ht", "en");
        using var browser = factory.CreateBrowser();

        var metadata = JsonDocument.Parse(await browser.Http.GetStringAsync(tenant.Url(".well-known/openid-configuration"), Cancellation)).RootElement;
        var english = JsonDocument.Parse(await browser.Http.GetStringAsync(factory.Tenant.Url(".well-known/openid-configuration"), Cancellation)).RootElement;

        Assert.Equal(["en", "ht"], metadata.GetProperty("ui_locales_supported").EnumerateArray().Select(value => value.GetString()));
        Assert.Equal(["en"], english.GetProperty("ui_locales_supported").EnumerateArray().Select(value => value.GetString()));
    }

    private static async Task<string> GetAsync(TestBrowser browser, string url, string? acceptLanguage = null)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, url);
        if (acceptLanguage is not null)
            request.Headers.TryAddWithoutValidation("Accept-Language", acceptLanguage);
        var response = await browser.Http.SendAsync(request, Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await ReadAsync(response);
    }

    private static Task<HttpResponseMessage> PickAsync(TestBrowser browser, TestTenant tenant, string language, string? returnUrl = null) =>
        browser.PostWithTokenFromAsync(tenant.Url("Auth/Account/Login"), tenant.Url("Auth/Account/Language"),
            ("Language", language), ("ReturnUrl", returnUrl ?? tenant.Url("Auth/Account/Login")));

    private static string LanguageOf(string page) => HtmlLanguage().Match(page) is { Success: true } match ? match.Groups[1].Value : "(none)";

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);

    [GeneratedRegex("<html lang=\"([^\"]*)\">")]
    private static partial Regex HtmlLanguage();
}
