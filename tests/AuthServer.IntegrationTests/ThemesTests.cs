using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0037: operators define themes in the configuration and pick one for each tenant, whose logo and accent color stay on top. The look
/// reaches every page and email, and a theme that is gone never stops anyone.
/// </summary>
public sealed class ThemesTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>The exit test of roadmap step 10.</summary>
    [Fact]
    public async Task Two_tenants_of_one_server_show_two_products_looks_on_their_pages_and_in_their_emails()
    {
        var harbor = await factory.CreateThemedTenantAsync("harbor");
        var forest = await factory.CreateThemedTenantAsync("forest");
        using var browser = AuthServerFactory.CreateBrowser(factory.Themed);

        var pages = new List<string>();
        var emails = new List<string>();
        foreach (var tenant in new[] { harbor, forest })
        {
            var user = await factory.CreateUserAsync(tenant);
            pages.Add(await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation));
            await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));
            emails.Add((await factory.Emails.WaitForAsync(user.Email!)).HtmlBody);
        }

        Assert.Contains($"<style>:root {{ {TestThemes.Harbor} }} @media (prefers-color-scheme: dark) {{ :root {{ color-scheme: dark; ", pages[0]);
        Assert.Contains($"<style>:root {{ {TestThemes.Forest} }}</style>", pages[1]);
        Assert.Contains("background:#eef4f1", emails[0]);
        Assert.Contains("border-radius:0px;background:#0b6e4f;color:#ffffff", emails[0]);
        Assert.Contains("font-family:'Trebuchet MS', sans-serif", emails[0]);
        Assert.Contains("background:#f6f1ea", emails[1]);
        Assert.Contains("border-radius:6px;background:#7a3e12;color:#ffffff", emails[1]);
        // Emails have no dark variant: mail clients darken them on their own, or don't.
        Assert.DoesNotContain("#101614", emails[0]);
    }

    [Fact]
    public async Task The_theme_covers_the_console_and_the_error_page_too()
    {
        var tenant = await factory.CreateThemedTenantAsync("forest");
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        using var browser = AuthServerFactory.CreateBrowser(factory.Themed);
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);

        foreach (var path in new[] { "Auth", "Auth/Admin/Users", "Auth/Error" })
            Assert.Contains(TestThemes.Forest, await browser.Http.GetStringAsync(tenant.Url(path), Cancellation));
        // The settings say which color counts without one of the tenant's own.
        Assert.Contains("placeholder=\"#7a3e12\"", await browser.Http.GetStringAsync(tenant.Url("Auth/Admin/Settings"), Cancellation));
    }

    [Fact]
    public async Task The_tenant_s_own_accent_color_and_logo_stay_on_top_of_the_theme()
    {
        var tenant = await factory.CreateThemedTenantAsync("harbor");
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(AccentColor: "#8a1c7c"));
        await factory.SetLogoAsync(tenant, TestData.Png());
        using var browser = AuthServerFactory.CreateBrowser(factory.Themed);

        var page = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);

        Assert.Contains("--background: #eef4f1; --accent: #8a1c7c; --link: #8a1c7c;", page);
        Assert.DoesNotContain("#0b6e4f", page);
        Assert.Contains($"<img src=\"{tenant.Url("Auth/Branding/Logo")}?v=", page);
        // In the dark, the logo's plate, and a shade of the color that reads there.
        var dark = page[page.IndexOf("@media", StringComparison.Ordinal)..];
        Assert.Contains("--plate: #ffffff;", dark);
        Assert.Matches("--link: #(?!8a1c7c)[0-9a-f]{6};", dark);
    }

    [Fact]
    public async Task A_tenant_without_a_theme_has_the_one_named_default_as_does_the_error_page_outside_a_tenant()
    {
        var tenant = await factory.CreateTenantAsync();
        using var browser = AuthServerFactory.CreateBrowser(factory.Themed);

        var login = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);
        var error = await browser.Http.GetStringAsync("/Auth/Error", Cancellation);

        Assert.Contains($"<style>:root {{ {TestThemes.Default} }}</style>", login);
        Assert.Contains($"<style>:root {{ {TestThemes.Default} }}</style>", error);
    }

    /// <summary>The factory's own server has no themes: as after an operator took them out of the configuration.</summary>
    [Fact]
    public async Task A_theme_that_is_gone_stops_nobody_and_is_logged_once_by_the_tenant_s_id()
    {
        var tenant = await factory.CreateThemedTenantAsync("harbor");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();

        var login = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        var home = await browser.GetAsync(tenant.Url("Auth"));
        await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));
        var email = await factory.Emails.WaitForAsync(user.Email!);

        Assert.DoesNotContain("<style>", login);
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
        Assert.Contains("background:#2457c5;color:#ffffff", email.HtmlBody);
        Assert.Equal(1, factory.Logs.Count($"Tenant {tenant.Id} has the theme harbor"));
    }

    // Picking one

    [Fact]
    public async Task An_operator_picks_a_theme_when_creating_a_tenant_and_changes_it()
    {
        using var browser = await OperatorAsync(factory.Themed);
        var slug = $"t{Guid.NewGuid():N}"[..20];

        var created = await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Themed"), ("Input.SignUp", "Closed"), ("Input.Theme", "harbor"),
            ("Input.AdministratorEmail", $"{TestData.Unique("owner")}@example.test"));
        Assert.Equal(HttpStatusCode.Redirect, created.StatusCode);
        var tenant = await factory.FindTenantAsync(slug);
        var edit = factory.System.Url($"Auth/Admin/Tenants/Edit/{tenant.Id}");
        var page = await browser.Http.GetStringAsync(edit, Cancellation);
        var picked = await factory.ThemeOfAsync(tenant.Id);
        await browser.SubmitFormAsync(edit, ("Input.DisplayName", "Themed"), ("Input.SignUp", "Closed"), ("Input.Status", "Active"), ("Input.Theme", "forest"));
        var changed = await factory.ThemeOfAsync(tenant.Id);
        await browser.SubmitFormAsync(edit, ("Input.DisplayName", "Themed"), ("Input.SignUp", "Closed"), ("Input.Status", "Active"), ("Input.Theme", ""));

        Assert.Equal("harbor", picked);
        Assert.Contains("<option selected=\"selected\">harbor</option>", page);
        Assert.Contains("<option>forest</option>", page);
        Assert.Equal("forest", changed);
        Assert.Null(await factory.ThemeOfAsync(tenant.Id));
        var events = await factory.AuditEventsAboutAsync(factory.System, AuditSubject.Tenant(tenant.Id));
        Assert.Equal(["forest", ""], events.Where(e => e.Action == AuditActions.TenantUpdated).OrderBy(e => e.OccurredAt)
            .Select(e => AuditService.DataOf(e).GetValueOrDefault("theme")));
    }

    [Fact]
    public async Task The_console_shows_a_theme_that_is_gone_and_keeps_it_through_other_changes()
    {
        var tenant = await factory.CreateThemedTenantAsync("harbor");
        using var browser = await OperatorAsync(factory);
        var edit = factory.System.Url($"Auth/Admin/Tenants/Edit/{tenant.Id}");

        var page = await browser.Http.GetStringAsync(edit, Cancellation);
        var renamed = await browser.SubmitFormAsync(edit,
            ("Input.DisplayName", "Renamed"), ("Input.SignUp", "Closed"), ("Input.Status", "Active"), ("Input.Theme", "harbor"));
        var refused = await browser.SubmitFormAsync(edit,
            ("Input.DisplayName", "Renamed again"), ("Input.SignUp", "Closed"), ("Input.Status", "Active"), ("Input.Theme", "forest"));

        Assert.Contains("harbor (gone)</option>", page);
        Assert.Matches("<option[^>]*selected=\"selected\"[^>]*>harbor \\(gone\\)", page);
        Assert.Contains("no longer defines this tenant's theme", page);
        Assert.Equal(HttpStatusCode.Redirect, renamed.StatusCode);
        Assert.Equal("harbor", await factory.ThemeOfAsync(tenant.Id));
        Assert.Contains("The server has no theme with this name", await refused.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task The_admin_api_sets_keeps_and_clears_a_tenant_s_theme()
    {
        using var browser = AuthServerFactory.CreateBrowser(factory.Themed);
        var token = await OperationsTokenAsync(browser);
        Task<HttpResponseMessage> Send(HttpMethod method, string path, object body) =>
            AdminApi.SendAsync(browser.Http, factory.System, token, method, path, body);

        var created = await AdminApi.ReadJsonAsync(await Send(HttpMethod.Post, "tenants", new
        {
            slug = $"t{Guid.NewGuid():N}"[..20],
            displayName = "Acme",
            theme = "harbor",
            administrator = new { email = $"{TestData.Unique("owner")}@example.test" },
        }));
        var path = $"tenants/{created.GetProperty("id").GetGuid()}";
        var renamed = await AdminApi.ReadJsonAsync(await Send(HttpMethod.Patch, path, new { displayName = "Acme Corp" }));
        var unknown = await Send(HttpMethod.Patch, path, new { theme = "ocean" });
        var changed = await AdminApi.ReadJsonAsync(await Send(HttpMethod.Patch, path, new { theme = "forest" }));
        var cleared = await AdminApi.ReadJsonAsync(await Send(HttpMethod.Patch, path, new { theme = (string?)null }));

        Assert.Equal("harbor", created.GetProperty("theme").GetString());
        Assert.Equal(("Acme Corp", "harbor"), (renamed.GetProperty("displayName").GetString(), renamed.GetProperty("theme").GetString()));
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(unknown));
        Assert.Equal("forest", changed.GetProperty("theme").GetString());
        Assert.Null(cleared.GetProperty("theme").GetString());
    }

    /// <summary>It's the operators' setting, as the tenant's name is: its own administrators change the logo and the accent color.</summary>
    [Fact]
    public async Task A_tenant_s_own_administrators_can_t_change_its_theme()
    {
        var tenant = await factory.CreateThemedTenantAsync("harbor");
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.TenantManage);
        using var browser = AuthServerFactory.CreateBrowser(factory.Themed);
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.TenantManage);

        var console = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Settings"),
            ("Input.Languages", "en"), ("Input.DefaultLanguage", "en"), ("Input.PasswordMinLength", "15"), ("Input.Theme", "forest"));
        var tenants = await browser.GetAsync(tenant.Url($"Auth/Admin/Tenants/Edit/{tenant.Id}"));
        var settings = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, "tenant", new { theme = "forest" });
        var asOperator = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, $"tenants/{tenant.Id}", new { theme = "forest" });

        Assert.Equal(HttpStatusCode.Redirect, console.StatusCode);
        Assert.NotEqual(HttpStatusCode.OK, tenants.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, settings.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, asOperator.StatusCode);
        Assert.Equal("harbor", await factory.ThemeOfAsync(tenant.Id));
    }

    private async Task<TestBrowser> OperatorAsync(WebApplicationFactory<Program> server)
    {
        var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        return browser;
    }

    private async Task<string> OperationsTokenAsync(TestBrowser browser)
    {
        var service = await factory.CreateServiceClientAsync(factory.System, AdminScopes.TenantsManage);
        return await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.TenantsManage);
    }
}
