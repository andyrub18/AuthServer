using System.Net;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0016: an email goes in its recipient's language when the tenant enables it, else in the tenant's default: never the page's,
/// nor the language of whoever sent it. Its look is the tenant's, and so is its sender name.
/// </summary>
public sealed class EmailLanguageTests(AuthServerFactory factory)
{
    private const string NewPassword = "N3w-Passw0rd!";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_invitation_from_the_console_goes_in_the_tenant_s_language_not_the_administrator_s()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("ht", "en", "ht");
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true, language: "en");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        var email = $"{TestData.Unique("invited")}@example.test";

        var response = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Users/Invite"), ("Input.Email", email));

        Assert.Contains("Invitation sent", await response.Content.ReadAsStringAsync(Cancellation));
        var sent = factory.Emails.LastSentTo(email)!;
        Assert.Equal("Konfigire kont ou", sent.Subject);
        Assert.Contains("Lyen an bon pandan 7 jou.", sent.TextBody);
    }

    [Fact]
    public async Task An_invitation_from_the_admin_api_goes_in_the_recipient_s_language()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "fr", "ht");
        var token = await TokenAsync(tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var (_, email) = await InviteAsync(browser, tenant, token, new { email = $"{TestData.Unique("invited")}@example.test", language = "ht-HT" });

        Assert.Equal("Konfigire kont ou", factory.Emails.LastSentTo(email)!.Subject);
    }

    [Fact]
    public async Task A_language_the_tenant_doesn_t_enable_gets_the_tenant_s_default()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("fr", "en", "fr");
        var token = await TokenAsync(tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var (_, email) = await InviteAsync(browser, tenant, token, new { email = $"{TestData.Unique("invited")}@example.test", language = "ht" });

        Assert.Equal("Configurez votre compte", factory.Emails.LastSentTo(email)!.Subject);
    }

    [Fact]
    public async Task Forgot_password_s_email_goes_in_the_user_s_language_whatever_the_page_s()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("en", "en", "ht");
        var user = await factory.CreateUserAsync(tenant, language: "ht");
        using var browser = factory.CreateBrowser();
        browser.Http.DefaultRequestHeaders.AcceptLanguage.ParseAdd("en");

        var page = await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));

        Assert.Contains("If an account uses this address", await page.Content.ReadAsStringAsync(Cancellation));
        var sent = await factory.Emails.WaitForAsync(user.Email!);
        Assert.Equal("Chwazi yon nouvo modpas", sent.Subject);
        Assert.Contains("Lyen an bon pandan 1 èdtan.", sent.TextBody);
    }

    [Fact]
    public async Task Emails_come_from_the_tenant_s_sender_name_in_its_color()
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(AccentColor: "#ffd700", EmailSenderName: "Acme Support"));
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();

        await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));

        var sent = await factory.Emails.WaitForAsync(user.Email!);
        Assert.Equal("Acme Support", sent.SenderName);
        Assert.Contains("background:#ffd700;color:#000000", sent.HtmlBody);
        Assert.Contains("<strong style=\"font-size:18px;color:#1f2328\">Test tenant</strong>", sent.HtmlBody);
    }

    [Fact]
    public async Task Without_a_sender_name_emails_come_from_the_server_s()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));

        Assert.Null((await factory.Emails.WaitForAsync(user.Email!)).SenderName);
    }

    /// <summary>
    /// ADR-0016's exit test: a tenant enables Creole, uploads its logo, sets its color and sender name, and writes its own Creole
    /// invitation; the admin API invites a user whose language is Creole. The email is the tenant's, in its look, and its link works.
    /// </summary>
    [Fact]
    public async Task A_tenant_s_own_creole_invitation_arrives_in_its_look_and_its_link_works()
    {
        var tenant = await factory.CreateTenantAsync();
        var token = await TokenAsync(tenant, AdminScopes.TenantManage, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var logo = TestData.Png();

        var patched = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, "tenant",
            new { languages = new[] { "en", "ht" }, accentColor = "#8A1C7C", emailSenderName = "Lekòl Lakay" });
        var uploaded = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Put, "tenant/logo", AdminApi.Image(logo, "image/png"));
        var written = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Put, "tenant/email-templates/invitation/ht", new
        {
            subject = "Byenveni nan {{tenant}}, {{first_name}}",
            body = "Bonjou {{first_name}},\n\nKreye modpas ou isit la:\n{{link}}\n\nLyen an bon pandan {{expires}}.",
        });
        var (id, email) = await InviteAsync(browser, tenant, token,
            new { email = $"{TestData.Unique("invited")}@example.test", firstName = "Woody", language = "ht" });

        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, uploaded.StatusCode);
        Assert.Equal(HttpStatusCode.OK, written.StatusCode);
        var sent = factory.Emails.LastSentTo(email)!;
        Assert.Equal("Lekòl Lakay", sent.SenderName);
        Assert.Equal("Byenveni nan Test tenant, Woody", sent.Subject);
        Assert.StartsWith("Bonjou Woody,\n\nKreye modpas ou isit la:\nhttps://localhost/t/", sent.TextBody);
        Assert.EndsWith("\n\nLyen an bon pandan 7 jou.", sent.TextBody);
        Assert.Contains("<html lang=\"ht\">", sent.HtmlBody);
        Assert.Contains("background:#8a1c7c;color:#ffffff", sent.HtmlBody);
        var logoUrl = $"{AuthServerFactory.PublicOrigin}{tenant.Url("Auth/Branding/Logo")}?v=";
        Assert.Contains($"<img src=\"{logoUrl}", sent.HtmlBody);
        Assert.Contains("alt=\"Test tenant\"", sent.HtmlBody);

        var served = await browser.GetAsync(tenant.Url("Auth/Branding/Logo"));
        Assert.Equal(logo, await served.Content.ReadAsByteArrayAsync(Cancellation));

        var link = factory.LinkSentTo(email);
        var set = await browser.PostWithTokenFromAsync(tenant.Url("Auth/Account/Login"), tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", NewPassword), ("Input.ConfirmPassword", NewPassword));
        Assert.Equal(HttpStatusCode.OK, set.StatusCode);
        var user = await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindAsync(id));
        Assert.Equal(UserStatus.Active, user!.Status);
        using var signIn = factory.CreateBrowser();
        await signIn.SignInAsync(tenant, email, NewPassword);
    }

    private async Task<string> TokenAsync(TestTenant tenant, params string[] scopes)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scopes);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, string.Join(' ', scopes));
    }

    // Creates the user, then sends the invitation: the link that verifies the address and sets a password.
    private static async Task<(Guid Id, string Email)> InviteAsync(TestBrowser browser, TestTenant tenant, string token, object user)
    {
        var created = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, "users", user);
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        var body = await AdminApi.ReadJsonAsync(created);
        var id = body.GetProperty("id").GetGuid();

        var sent = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, $"users/{id}/action-email",
            new { actions = new[] { "verify_email", "set_password" } });
        Assert.Equal(HttpStatusCode.NoContent, sent.StatusCode);
        return (id, body.GetProperty("email").GetString()!);
    }
}
