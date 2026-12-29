using System.Net;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0037: an app that embeds AuthServer replaces the pages' layout with its own file, which includes three partial views by name. Those
/// names are a promise: the tenant's look, the picker and "Sign out" work there as in AuthServer's own layout.
/// </summary>
public sealed class EmbeddedLayoutTests(AuthServerFactory factory, AppWithItsOwnLayout app) : IClassFixture<AppWithItsOwnLayout>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_app_s_layout_shows_the_tenant_s_look()
    {
        var tenant = await factory.CreateThemedTenantAsync("forest");
        await factory.SetLogoAsync(tenant, TestData.Png());
        var unbranded = await factory.CreateThemedTenantAsync("harbor");
        using var browser = app.CreateBrowser();

        var page = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);
        var other = await browser.Http.GetStringAsync(unbranded.Url("Auth/Account/Login"), Cancellation);

        Assert.Contains("The app's own footer", page);
        Assert.Contains("_content/AuthServer.AspNetCore/css/authserver.css", page);
        Assert.Contains(TestThemes.Forest, page);
        Assert.Contains($"<img src=\"{tenant.Url("Auth/Branding/Logo")}?v=", page);
        Assert.Contains(TestThemes.Harbor, other);
        Assert.Contains("Test tenant", other);
    }

    [Fact]
    public async Task The_picker_and_sign_out_work_in_the_app_s_layout()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr");
        var user = await factory.CreateUserAsync(tenant, isAdministrator: true);
        using var browser = app.CreateBrowser();

        var login = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);
        await browser.PressAsync(login, "Français");
        var inFrench = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        var home = await browser.Http.GetStringAsync(tenant.Url("Auth"), Cancellation);
        var signedOut = await browser.PressAsync(home, "Se déconnecter");

        Assert.Contains("The app's own footer", login);
        Assert.DoesNotContain(tenant.Url("Auth/Admin"), login);
        Assert.Contains("<html lang=\"fr\">", inFrench);
        Assert.Contains($"href=\"{tenant.Url("Auth/Admin")}\"", home);
        Assert.Equal(HttpStatusCode.Redirect, signedOut.StatusCode);
        Assert.Equal(tenant.Url("Auth/Account/Login"), Oidc.PathOf(signedOut.Headers.Location!));
    }

    /// <summary>The error page reads nothing stored in the app's layout either, and works outside a tenant.</summary>
    [Fact]
    public async Task The_error_page_works_in_the_app_s_layout()
    {
        var tenant = await factory.CreateThemedTenantAsync("forest");
        await factory.SetLogoAsync(tenant, TestData.Png());
        using var browser = app.CreateBrowser();

        var inside = await browser.Http.GetStringAsync(tenant.Url("Auth/Error"), Cancellation);
        var outside = await browser.Http.GetStringAsync("/Auth/Error", Cancellation);

        Assert.Contains("The app's own footer", inside);
        Assert.Contains(TestThemes.Forest, inside);
        Assert.DoesNotContain("Branding/Logo", inside);
        Assert.Contains("The app's own footer", outside);
        Assert.Contains(TestThemes.Default, outside);
    }
}

/// <summary>An app that embeds AuthServer with themes and a layout of its own, compiled in <c>AuthServer.EmbeddedLayout</c>.</summary>
public sealed class AppWithItsOwnLayout(AuthServerFactory factory) : EmbeddingApp(factory)
{
    protected override IEnumerable<(string Name, string Value)> Settings => TestThemes.Settings;

    // Before AuthServer's own pages, as an app's always are: the first view found at a path is the one that counts.
    protected override void ConfigureServices(IServiceCollection services) =>
        services.AddRazorPages().AddApplicationPart(System.Reflection.Assembly.Load("AuthServer.EmbeddedLayout"));
}
