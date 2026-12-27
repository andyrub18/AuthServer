using System.Net;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The console's Tenant and Email templates pages (ADR-0016): the same services as the admin API's <c>/tenant</c>, for the tenant's
/// administrators, in English.
/// </summary>
public sealed class ConsoleTenantTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_administrator_changes_the_tenant_s_languages_and_look()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;

        var response = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Settings"),
            ("Input.Languages", "ht"), ("Input.Languages", "en"), ("Input.DefaultLanguage", "ht"),
            ("Input.AccentColor", "#8A1C7C"), ("Input.EmailSenderName", " Acme "), ("Input.PasswordMinLength", "20"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(tenant.Url("Auth/Admin/Settings?done=saved"), Oidc.PathOf(response.Headers.Location!));
        var settings = await SettingsAsync(tenant);
        Assert.Equal(["en", "ht"], settings.Languages);
        Assert.Equal("ht", settings.DefaultLanguage);
        Assert.Equal("#8a1c7c", settings.AccentColor);
        Assert.Equal("Acme", settings.EmailSenderName);
        Assert.Equal(20, settings.PasswordMinLength);
        Assert.Contains("The settings are saved.", await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Admin/Settings?done=saved"))));
    }

    [Fact]
    public async Task A_refused_setting_is_shown_and_nothing_changes()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;

        var page = await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Settings"),
            ("Input.Languages", "en"), ("Input.DefaultLanguage", "en"), ("Input.AccentColor", "red"), ("Input.EmailSenderName", "")));

        Assert.Contains("#RRGGBB", page);
        Assert.Null((await SettingsAsync(tenant)).AccentColor);
    }

    [Theory]
    [InlineData("7", "The shortest password is from 8 to 64 characters long.")]
    [InlineData("65", "The shortest password is from 8 to 64 characters long.")]
    [InlineData("many", "&#x27;many&#x27;")]
    public async Task A_refused_password_length_is_shown_and_nothing_else_is_saved(string length, string message)
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;

        var page = await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Settings"),
            ("Input.Languages", "en"), ("Input.DefaultLanguage", "en"), ("Input.EmailSenderName", "Acme"), ("Input.PasswordMinLength", length)));

        Assert.Contains(message, page);
        var settings = await SettingsAsync(tenant);
        Assert.Equal((15, null), (settings.PasswordMinLength, settings.EmailSenderName));
    }

    [Fact]
    public async Task An_administrator_sets_how_long_sessions_and_tokens_last_and_empties_one_for_the_server_s()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        var page = tenant.Url("Auth/Admin/Settings");
        (string, string)[] others = [("Input.Languages", "en"), ("Input.DefaultLanguage", "en")];

        await browser.SubmitFormAsync(page,
            [.. others, ("Input.SessionIdle.Count", "90"), ("Input.SessionIdle.Unit", "Minutes"), ("Input.SessionMax.Count", "2"), ("Input.SessionMax.Unit", "Days"),
                ("Input.AccessToken.Count", "12"), ("Input.AccessToken.Unit", "Hours")]);
        var set = await SettingsAsync(tenant);
        var shown = await ReadAsync(await browser.GetAsync(page));
        await browser.SubmitFormAsync(page, [.. others, ("Input.SessionIdle.Count", ""), ("Input.SessionIdle.Unit", "Minutes")]);

        Assert.Equal(
            new TenantLifetimes { SessionIdle = TimeSpan.FromMinutes(90), SessionMax = TimeSpan.FromDays(2), AccessToken = TimeSpan.FromHours(12) }, set.Lifetimes);
        Assert.Matches("name=\"Input.SessionIdle.Count\" value=\"90\"", shown);
        Assert.Matches("name=\"Input.SessionMax.Count\" value=\"2\"", shown);
        Assert.Matches("name=\"Input.RefreshTokenIdle.Count\" value=\"\"", shown);
        Assert.Contains("At most 90 days. The server's: 14 days.", shown);
        // An empty field has the unit of the server's value it shows: 14 days, then 30 typed over it, isn't 30 hours.
        Assert.Matches("name=\"Input.RefreshTokenIdle.Unit\">(<option value=\"[01]\">\\w+</option>\\s*)+<option selected=\"selected\" value=\"2\">Days", shown);
        // The form didn't send the others: they stay.
        Assert.Equal(new TenantLifetimes { SessionMax = TimeSpan.FromDays(2), AccessToken = TimeSpan.FromHours(12) }, (await SettingsAsync(tenant)).Lifetimes);
    }

    [Theory]
    [InlineData("2", "Days", "A session&#x27;s unused limit (2 days) can&#x27;t be longer than a session&#x27;s maximum (1 day).")]
    [InlineData("2147483647", "Days", "A session&#x27;s unused limit must be from 5 minutes to 30 days, in whole minutes.")]
    [InlineData("0", "Hours", "A session&#x27;s unused limit must be from 5 minutes to 30 days, in whole minutes.")]
    [InlineData("long", "Hours", "&#x27;long&#x27;")]
    public async Task A_refused_lifetime_is_shown_and_nothing_else_is_saved(string count, string unit, string message)
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;

        var page = await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Settings"),
            ("Input.Languages", "en"), ("Input.DefaultLanguage", "en"), ("Input.EmailSenderName", "Acme"),
            ("Input.SessionIdle.Count", count), ("Input.SessionIdle.Unit", unit)));

        Assert.Contains(message, page);
        Assert.Matches($"name=\"Input.SessionIdle.Count\" value=\"{count}\"", page);
        var settings = await SettingsAsync(tenant);
        Assert.Equal((new TenantLifetimes(), null), (settings.Lifetimes, settings.EmailSenderName));
    }

    [Fact]
    public async Task A_refused_logo_leaves_every_setting_in_the_form_as_it_is_stored()
    {
        // The form is drawn from the stored settings then: one left out would be saved as its default at the next "Save". Two-step
        // sign-in, for example, would stop being required.
        var tenant = await factory.CreateTenantAsync();
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, administrator.Id);
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(EmailSenderName: "Acme", Mfa: MfaPolicy.Required, PasswordMinLength: 20,
            Lifetimes: _ => new() { RefreshTokenMax = TimeSpan.FromDays(200) }));
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(tenant, administrator.Email!, Totp.Code(authenticator.Key, 1));
        var page = tenant.Url("Auth/Admin/Settings");

        var refused = await ReadAsync(await browser.PostFileWithTokenFromAsync(page, page + "?handler=Logo", "logo", "logo.svg", "image/svg+xml", [1, 2, 3]));

        Assert.Contains("value=\"Acme\"", refused);
        Assert.Contains("value=\"20\"", refused);
        Assert.Matches("name=\"Input.RefreshTokenMax.Count\" value=\"200\"", refused);
        Assert.Contains("value=\"Required\" selected=\"selected\"", refused);
        Assert.DoesNotContain("value=\"Optional\" selected", refused);
    }

    [Fact]
    public async Task An_administrator_uploads_and_removes_the_logo_after_a_confirmation()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        var logo = TestData.Png();
        var page = tenant.Url("Auth/Admin/Settings");
        var confirmation = tenant.Url("Auth/Admin/Settings/RemoveLogo");

        var uploaded = await browser.PostFileWithTokenFromAsync(page, page + "?handler=Logo", "logo", "logo.png", "image/png", logo);
        var served = await (await browser.GetAsync(tenant.Url("Auth/Branding/Logo"))).Content.ReadAsByteArrayAsync(Cancellation);
        var settings = await ReadAsync(await browser.GetAsync(page));
        var asked = await ReadAsync(await browser.GetAsync(confirmation));
        var stillServed = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));
        var removed = await browser.PostWithTokenFromAsync(confirmation, confirmation);

        Assert.Equal(tenant.Url("Auth/Admin/Settings?done=logo_saved"), Oidc.PathOf(uploaded.Headers.Location!));
        Assert.Equal(logo, served);
        Assert.Contains($"href=\"{confirmation}\"", settings);
        Assert.Contains("Remove the logo", asked);
        Assert.Equal(HttpStatusCode.OK, stillServed.StatusCode);
        Assert.Equal(tenant.Url("Auth/Admin/Settings?done=logo_removed"), Oidc.PathOf(removed.Headers.Location!));
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(tenant.Url("Auth/Branding/Logo"))).StatusCode);
        Assert.Equal(page, Oidc.PathOf((await browser.GetAsync(confirmation)).Headers.Location!));
    }

    [Fact]
    public async Task An_svg_logo_is_refused_in_the_console_too()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        var page = tenant.Url("Auth/Admin/Settings");

        var response = await browser.PostFileWithTokenFromAsync(page, page + "?handler=Logo", "logo", "logo.svg", "image/svg+xml",
            "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"u8.ToArray());

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("SVG", await ReadAsync(response));
        Assert.Null((await SettingsAsync(tenant)).Logo);
    }

    [Fact]
    public async Task The_templates_page_lists_each_message_in_each_enabled_language()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(["en", "ht"], "en"));

        var page = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Admin/EmailTemplates")));

        Assert.All(EmailMessages.All, message =>
        {
            Assert.Contains($"href=\"{tenant.Url($"Auth/Admin/EmailTemplates/Edit/{message}/en")}\"", page);
            Assert.Contains($"href=\"{tenant.Url($"Auth/Admin/EmailTemplates/Edit/{message}/ht")}\"", page);
        });
        Assert.DoesNotContain("/fr\"", page);
    }

    [Fact]
    public async Task An_administrator_previews_saves_and_resets_a_template_after_a_confirmation()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        var edit = tenant.Url("Auth/Admin/EmailTemplates/Edit/invitation/en");

        var shown = await ReadAsync(await browser.GetAsync(edit));
        var preview = await ReadAsync(await browser.PostWithTokenFromAsync(edit, edit + "?handler=Preview",
            ("Input.Subject", "Welcome to {{tenant}}"), ("Input.Body", "<b>Hi</b> from {{tenant}}\n\n{{link}}")));
        var unsaved = await TemplateAsync(tenant);
        var saved = await browser.PostWithTokenFromAsync(edit, edit,
            ("Input.Subject", "Welcome to {{tenant}}"), ("Input.Body", "Hi\n\n{{link}}"));
        var custom = await TemplateAsync(tenant);
        var confirmation = tenant.Url("Auth/Admin/EmailTemplates/Reset/invitation/en");
        var asked = await ReadAsync(await browser.GetAsync(confirmation));
        var stillCustom = await TemplateAsync(tenant);
        var reset = await browser.PostWithTokenFromAsync(confirmation, confirmation);

        Assert.Contains("Set up your account", shown);
        // The preview's HTML sits in a sandboxed frame, encoded twice: once by the renderer, once in the attribute.
        Assert.Contains("<iframe class=\"preview\" sandbox srcdoc=\"", preview);
        Assert.Contains("&amp;lt;b&amp;gt;Hi&amp;lt;/b&amp;gt; from Test tenant", preview);
        Assert.DoesNotContain("<b>Hi</b>", preview);
        Assert.Contains("Welcome to Test tenant", preview);
        Assert.False(unsaved!.Custom);
        Assert.Equal(edit + "?done=saved", Oidc.PathOf(saved.Headers.Location!));
        Assert.True(custom!.Custom);
        Assert.Equal("Welcome to {{tenant}}", custom.Subject);
        Assert.Contains("Welcome to {{tenant}}", asked);
        Assert.True(stillCustom!.Custom);
        Assert.Equal(edit + "?done=reset", Oidc.PathOf(reset.Headers.Location!));
        Assert.False((await TemplateAsync(tenant))!.Custom);
        Assert.Equal(edit, Oidc.PathOf((await browser.GetAsync(confirmation)).Headers.Location!));
    }

    [Fact]
    public async Task A_refused_template_is_shown_and_not_saved()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        var edit = tenant.Url("Auth/Admin/EmailTemplates/Edit/invitation/en");

        var page = await ReadAsync(await browser.SubmitFormAsync(edit, ("Input.Subject", "Hello"), ("Input.Body", "No link, {{nickname}}.")));

        Assert.Contains("{{link}}", page);
        Assert.Contains("{{nickname}}", page);
        Assert.False((await TemplateAsync(tenant))!.Custom);
    }

    [Fact]
    public async Task A_stored_template_the_rules_no_longer_accept_shows_its_problems_when_opened()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        // Straight to the store, as an invitation saved before ADR-0017 took the names out of it could be.
        await factory.UseAsync<IEmailTemplateStore, bool>(tenant, async store =>
        {
            await store.SaveAsync("invitation", "en", "Welcome {{first_name}}", "Hi {{last_name}}\n\n{{link}}", DateTimeOffset.UtcNow, Cancellation);
            return true;
        });

        var page = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Admin/EmailTemplates/Edit/invitation/en")));

        Assert.Contains("The subject holds {{first_name}}", page);
        Assert.Contains("The body holds {{last_name}}", page);
    }

    [Fact]
    public async Task The_editor_shows_names_only_in_the_emails_that_offer_them()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;

        var invitation = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Admin/EmailTemplates/Edit/invitation/en")));
        var reset = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Admin/EmailTemplates/Edit/password_reset/en")));

        Assert.Contains("Placeholders: {{tenant}}, {{link}}, {{expires}}.", invitation);
        Assert.Contains("Placeholders: {{tenant}}, {{first_name}}, {{last_name}}, {{link}}, {{expires}}.", reset);
        Assert.DoesNotContain("validation-summary-errors", invitation);
    }

    [Theory]
    [InlineData("Auth/Admin/EmailTemplates/Edit/welcome/en")]
    [InlineData("Auth/Admin/EmailTemplates/Edit/invitation/es")]
    [InlineData("Auth/Admin/EmailTemplates/Reset/welcome/en")]
    [InlineData("Auth/Admin/EmailTemplates/Reset/invitation/es")]
    public async Task An_unknown_template_is_not_found(string path)
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;

        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(tenant.Url(path))).StatusCode);
    }

    [Fact]
    public async Task The_console_stays_english_whatever_the_tenant_s_languages()
    {
        var (tenant, browser) = await AdministratorAsync();
        using var _ = browser;
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(["en", "fr"], "fr"));
        browser.Http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("fr");

        var console = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/Admin/Settings")));
        var account = await ReadAsync(await browser.GetAsync(tenant.Url("Auth/")));

        Assert.Contains("<html lang=\"en\">", console);
        Assert.DoesNotContain(tenant.Url("Auth/Account/Language"), console);
        Assert.Contains("<html lang=\"fr\">", account);
    }

    [Theory]
    [InlineData("Auth/Admin/Settings")]
    [InlineData("Auth/Admin/EmailTemplates")]
    [InlineData("Auth/Admin/EmailTemplates/Edit/invitation/en")]
    [InlineData("Auth/Admin/EmailTemplates/Reset/invitation/en")]
    [InlineData("Auth/Admin/Settings/RemoveLogo")]
    public async Task The_tenant_pages_are_refused_to_users_who_aren_t_administrators(string path)
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);

        var response = await browser.GetAsync(tenant.Url(path));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(response.Headers.Location!));
    }

    // A tenant of its own, since a test changes its settings, and a browser signed in as its administrator.
    private async Task<(TestTenant Tenant, TestBrowser Browser)> AdministratorAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return (tenant, browser);
    }

    private Task<TenantSettings> SettingsAsync(TestTenant tenant) =>
        factory.UseAsync<TenantSettingsService, TenantSettings>(tenant, settings => settings.GetAsync(Cancellation));

    private Task<EmailTemplateView?> TemplateAsync(TestTenant tenant) =>
        factory.UseAsync<EmailTemplateService, EmailTemplateView?>(tenant, templates => templates.GetAsync("invitation", "en", Cancellation));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
