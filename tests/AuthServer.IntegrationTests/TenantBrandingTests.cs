using System.Net;
using AuthServer.Core.Tenancy;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0016: a tenant's logo, served to anyone from its own tenant's path with its stored type and no room for sniffing, and its
/// accent color, which only a <c>#RRGGBB</c> value reaches the pages' style sheet as.
/// </summary>
public sealed class TenantBrandingTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_logo_is_served_to_anyone_with_its_type_and_nothing_to_sniff_or_run()
    {
        var tenant = await factory.CreateTenantAsync();
        var logo = TestData.Png();
        await factory.SetLogoAsync(tenant, logo);
        using var browser = factory.CreateBrowser();

        var response = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("image/png", response.Content.Headers.ContentType?.MediaType);
        Assert.Equal(["nosniff"], response.Headers.GetValues("X-Content-Type-Options"));
        Assert.Equal(["default-src 'none'"], response.Headers.GetValues("Content-Security-Policy"));
        Assert.True(response.Headers.CacheControl?.Public);
        Assert.Equal(TimeSpan.FromHours(1), response.Headers.CacheControl?.MaxAge);
        Assert.NotNull(response.Headers.ETag);
        Assert.Equal(logo, await response.Content.ReadAsByteArrayAsync(Cancellation));
    }

    [Fact]
    public async Task A_logo_the_browser_holds_answers_not_modified()
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.SetLogoAsync(tenant, TestData.Png());
        using var browser = factory.CreateBrowser();
        var first = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));

        using var again = new HttpRequestMessage(HttpMethod.Get, tenant.Url("Auth/Branding/Logo"));
        again.Headers.IfNoneMatch.Add(first.Headers.ETag!);
        var response = await browser.Http.SendAsync(again, Cancellation);

        Assert.Equal(HttpStatusCode.NotModified, response.StatusCode);
    }

    [Fact]
    public async Task A_new_logo_gets_a_new_etag_and_a_new_address_on_pages()
    {
        var tenant = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();
        await factory.SetLogoAsync(tenant, TestData.Png());
        var before = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));
        var pageBefore = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Account/Login")));

        await factory.SetLogoAsync(tenant, TestData.Png());
        var after = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));
        var pageAfter = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Account/Login")));

        Assert.NotEqual(before.Headers.ETag, after.Headers.ETag);
        Assert.NotEqual(LogoSource(pageBefore, tenant), LogoSource(pageAfter, tenant));
    }

    [Fact]
    public async Task Another_tenant_s_logo_is_never_served()
    {
        var tenant = await factory.CreateTenantAsync();
        var other = await factory.CreateTenantAsync();
        var logo = TestData.Png();
        var otherLogo = TestData.Png();
        await factory.SetLogoAsync(other, otherLogo);
        using var browser = factory.CreateBrowser();

        var none = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));
        await factory.SetLogoAsync(tenant, logo);
        var own = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));

        Assert.Equal(HttpStatusCode.NotFound, none.StatusCode);
        Assert.Equal(logo, await own.Content.ReadAsByteArrayAsync(Cancellation));
        Assert.Equal(otherLogo, await (await browser.GetAsync(other.Url("Auth/Branding/Logo"))).Content.ReadAsByteArrayAsync(Cancellation));
    }

    [Fact]
    public async Task Pages_show_the_logo_with_the_tenant_s_name_and_its_accent_color()
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.SetLogoAsync(tenant, TestData.Png());
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(AccentColor: "#FFD700"));
        using var browser = factory.CreateBrowser();

        var page = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Account/Login")));

        Assert.Contains("<style>:root { --accent: #ffd700; --accent-text: #000000; --link: #7e701b; }</style>", page);
        Assert.Contains($"<img src=\"{tenant.Url("Auth/Branding/Logo")}?v=", page);
        Assert.Contains("alt=\"Test tenant\" class=\"logo\"", page);
    }

    [Fact]
    public async Task Without_branding_pages_name_the_tenant_in_authserver_s_own_colors()
    {
        var tenant = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        var page = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Account/Login")));

        Assert.DoesNotContain("<style>", page);
        Assert.DoesNotContain("Auth/Branding/Logo", page);
        Assert.Contains("Test tenant", page);
    }

    [Theory]
    [InlineData("red")]
    [InlineData("#12345")]
    [InlineData("#1234567")]
    [InlineData("#12345g")]
    [InlineData("#123456;}body{display:none")]
    [InlineData("#123456</style><script>")]
    [InlineData("rgb(1,2,3)")]
    public async Task An_accent_color_other_than_rrggbb_is_refused(string accent)
    {
        var tenant = await factory.CreateTenantAsync();

        var result = await factory.UseAsync<TenantSettingsService, Core.AdminResult>(tenant, settings =>
            settings.UpdateAsync(new TenantSettingsChange(AccentColor: accent), Cancellation));

        Assert.False(result.Succeeded);
        Assert.Null((await factory.UseAsync<TenantSettingsService, TenantSettings>(tenant, settings => settings.GetAsync(Cancellation))).AccentColor);
    }

    [Fact]
    public async Task The_error_page_reads_nothing_stored_since_its_error_may_be_the_database_s()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        await factory.SetLogoAsync(tenant, TestData.Png());
        var user = await factory.CreateUserAsync(tenant, language: "fr");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        var response = await browser.GetAsync(tenant.Url("Auth/Error"));
        var page = await ReadAsync(response);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("<html lang=\"en\">", page);
        Assert.DoesNotContain("Branding/Logo", page);
        // Nor does it offer the picker, whose form needs the key ring for its antiforgery token.
        Assert.DoesNotContain("Account/Language", page);
        // Elsewhere, the same user gets their own language.
        Assert.Contains("<html lang=\"fr\">", await ReadAsync(await browser.GetAsync(tenant.Url("Auth/"))));
    }

    private static string LogoSource(string page, TestTenant tenant)
    {
        var start = page.IndexOf($"<img src=\"{tenant.Url("Auth/Branding/Logo")}", StringComparison.Ordinal);
        Assert.True(start >= 0);
        return page[start..page.IndexOf('"', start + 10)];
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
