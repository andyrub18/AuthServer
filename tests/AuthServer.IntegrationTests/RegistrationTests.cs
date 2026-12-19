using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0019: registration asks for no password. Its emailed link confirms the address and sets the password, so only whoever
/// holds the inbox ever sets one, and someone who registers another person's address can't sign in to it once its owner confirms.
/// </summary>
public sealed class RegistrationTests(AuthServerFactory factory)
{
    private const string OwnersPassword = "Owner-Passw0rd-1";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Registration_creates_an_invited_account_with_an_unconfirmed_address_and_no_password()
    {
        using var browser = factory.CreateBrowser();
        var email = NewEmail();

        var registered = await RegisterAsync(browser, factory.Tenant, email);

        var page = await ReadAsync(registered);
        Assert.Contains("Check your email", page);
        Assert.Contains("Open it to confirm your address and choose your password.", page);
        var user = await FindAsync(factory.Tenant, email);
        Assert.Equal((false, null, UserStatus.Invited), (user.EmailConfirmed, user.PasswordHash, user.Status));
    }

    [Fact]
    public async Task The_register_page_asks_for_no_password()
    {
        using var browser = factory.CreateBrowser();

        var page = await ReadAsync(await browser.GetAsync(factory.Tenant.Url("Auth/Account/Register")));

        Assert.Contains("name=\"Input.Email\"", page);
        Assert.DoesNotContain("type=\"password\"", page);
    }

    [Fact]
    public async Task A_password_posted_to_the_register_page_anyway_is_ignored()
    {
        using var browser = factory.CreateBrowser();
        var email = NewEmail();

        await RegisterAsync(browser, factory.Tenant, email, ("Input.Password", TestData.Password));

        Assert.Null((await FindAsync(factory.Tenant, email)).PasswordHash);
    }

    [Fact]
    public async Task No_password_signs_in_to_a_registered_account_before_its_link_is_used()
    {
        using var browser = factory.CreateBrowser();
        var email = NewEmail();
        await RegisterAsync(browser, factory.Tenant, email, ("Input.Password", TestData.Password));

        var signIn = await ReadAsync(await SignInAsync(browser, factory.Tenant, email, TestData.Password));

        // The common answer: the account has no password to be right about, so nothing says it needs confirming.
        Assert.Contains("Invalid email or password.", signIn);
        Assert.DoesNotContain("Confirm your email address", signIn);
        Assert.Single(factory.Emails.SentTo(email));
    }

    [Fact]
    public async Task The_registration_email_s_one_link_confirms_the_address_and_sets_the_password()
    {
        using var browser = factory.CreateBrowser();
        var email = NewEmail();
        await RegisterAsync(browser, factory.Tenant, email);
        var user = await FindAsync(factory.Tenant, email);

        var sent = factory.Emails.LastSentTo(email)!;
        Assert.Equal("Finish creating your account", sent.Subject);
        Assert.Contains("Someone signed up at Test tenant with this email address.", sent.TextBody);
        Assert.Contains("The link works for 1 day.", sent.TextBody);
        var link = TestData.LinkIn(sent);
        var stored = Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Equal((ActionPurpose.Invitation, TimeSpan.FromDays(1)), (stored.Purpose, stored.ExpiresAt - stored.CreatedAt));

        Assert.Contains("Set up your account", await ReadAsync(await browser.GetAsync(link)));
        Assert.Contains("Password set", await ReadAsync(await SetPasswordAsync(browser, factory.Tenant, link, OwnersPassword)));

        var finished = await FindAsync(factory.Tenant, email);
        Assert.Equal((true, UserStatus.Active), (finished.EmailConfirmed, finished.Status));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        Assert.Contains(events, e => e.Action == AuditActions.UserEmailVerified && e.ActorId == user.Id.ToString());
        Assert.Contains(events, e => e.Action == AuditActions.UserPasswordSet && e.ActorId == user.Id.ToString());
        Assert.Equal(HttpStatusCode.Redirect, (await SignInAsync(browser, factory.Tenant, email, OwnersPassword)).StatusCode);
    }

    [Fact]
    public async Task The_registration_email_goes_in_the_tenant_s_default_language_since_a_new_user_has_none()
    {
        var tenant = await factory.CreateTenantAsync(SignUpMode.Open);
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(["en", "fr"], "fr"));
        using var browser = factory.CreateBrowser();
        var email = NewEmail();

        await RegisterAsync(browser, tenant, email);

        var sent = factory.Emails.LastSentTo(email)!;
        Assert.Equal("Terminez la création de votre compte", sent.Subject);
        Assert.Contains("Le lien est valable pendant 1 jour.", sent.TextBody);
        Assert.StartsWith($"{AuthServerFactory.PublicOrigin}{tenant.Url("Auth/Account/Action?token=")}", TestData.UrlIn(sent));
    }

    [Fact]
    public async Task Someone_else_s_registration_ends_with_the_owner_s_password_alone()
    {
        var email = NewEmail();
        using var registrant = factory.CreateBrowser();
        using var owner = factory.CreateBrowser();
        await RegisterAsync(registrant, factory.Tenant, email, ("Input.Password", TestData.Password));

        // The owner opens the email they didn't expect, and chooses a password.
        var link = factory.LinkSentTo(email);
        Assert.Contains("Password set", await ReadAsync(await SetPasswordAsync(owner, factory.Tenant, link, OwnersPassword)));

        Assert.Contains("Invalid email or password.", await ReadAsync(await SignInAsync(registrant, factory.Tenant, email, TestData.Password)));
        Assert.Equal(HttpStatusCode.Redirect, (await SignInAsync(owner, factory.Tenant, email, OwnersPassword)).StatusCode);
    }

    [Fact]
    public async Task Registering_a_taken_address_says_so_offers_forgot_password_and_sends_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var forgotPassword = $"href=\"{factory.Tenant.Url("Auth/Account/ForgotPassword")}\"";
        Assert.DoesNotContain(forgotPassword, await ReadAsync(await browser.GetAsync(factory.Tenant.Url("Auth/Account/Register"))));

        var page = await ReadAsync(await RegisterAsync(browser, factory.Tenant, user.Email!));

        Assert.Contains("An account already uses this address.", page);
        Assert.Contains(forgotPassword, page);
        Assert.Empty(factory.Emails.SentTo(user.Email!));
    }

    [Fact]
    public async Task A_tenant_s_own_registration_template_is_what_registration_sends()
    {
        var tenant = await factory.CreateTenantAsync(SignUpMode.Open);
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.TenantManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.TenantManage);
        const string path = "tenant/email-templates/registration/en";

        var before = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Get, path));
        var saved = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Put, path,
            new { subject = "Welcome to {{tenant}}", body = "Finish here: {{link}} (for {{expires}})" });
        var email = NewEmail();
        await RegisterAsync(browser, tenant, email);

        Assert.Equal("Finish creating your account", before.GetProperty("subject").GetString());
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        var sent = factory.Emails.LastSentTo(email)!;
        Assert.Equal("Welcome to Test tenant", sent.Subject);
        Assert.StartsWith("Finish here: ", sent.TextBody);
        Assert.Contains("(for 1 day)", sent.TextBody);
    }

    private static string NewEmail() => $"{TestData.Unique("registered")}@example.test";

    private static Task<HttpResponseMessage> RegisterAsync(
        TestBrowser browser, TestTenant tenant, string email, params (string Name, string Value)[] extra) =>
        browser.SubmitFormAsync(tenant.Url("Auth/Account/Register"),
            [("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"), ("Input.Email", email), .. extra]);

    private static Task<HttpResponseMessage> SignInAsync(TestBrowser browser, TestTenant tenant, string email, string password) =>
        browser.SubmitFormAsync(tenant.Url("Auth/Account/Login"), ("Input.Email", email), ("Input.Password", password));

    /// <summary>What the link page's form does: posts the secret and the password, in the body, to the bare page.</summary>
    private static Task<HttpResponseMessage> SetPasswordAsync(TestBrowser browser, TestTenant tenant, string link, string password) =>
        browser.PostWithTokenFromAsync(link, tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", password), ("Input.ConfirmPassword", password));

    private async Task<User> FindAsync(TestTenant tenant, string email)
    {
        var user = await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindByEmailAsync(email));
        Assert.NotNull(user);
        return user;
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
