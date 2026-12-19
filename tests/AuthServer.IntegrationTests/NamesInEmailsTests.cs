using System.Net;
using AuthServer.Core;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0017: a user's names go only into an email to an address proven to be theirs. Whoever chose the names may not own the
/// address: someone who registers with another's address, or a product's user who invites a stranger. Each test has a tenant of
/// its own, since it writes the tenant's templates.
/// </summary>
public sealed class NamesInEmailsTests(AuthServerFactory factory)
{
    // Names someone else could choose. Their spaces and dot never occur in a link's secret, so they can't turn up by chance.
    private const string ChosenFirstName = "Your account is locked, call +1 555 0100";
    private const string ChosenLastName = "evil.example";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Signing_up_with_a_chosen_name_sends_neither_the_name_nor_the_placeholder_to_the_address_given()
    {
        var tenant = await factory.CreateTenantAsync(SignUpMode.Open);
        await StoreAsBeforeAsync(tenant, EmailMessages.EmailVerification, "Hello {{first_name}}", "Dear {{first_name}} {{last_name}},\n\n{{link}}");
        using var browser = factory.CreateBrowser();
        var email = $"{TestData.Unique("someone-else")}@example.test";

        var registered = await browser.SubmitFormAsync(tenant.Url("Auth/Account/Register"),
            ("Input.FirstName", ChosenFirstName), ("Input.LastName", ChosenLastName), ("Input.Email", email), ("Input.Password", TestData.Password));

        Assert.Contains("Check your email", await registered.Content.ReadAsStringAsync(Cancellation));
        var sent = factory.Emails.LastSentTo(email)!;
        Assert.Equal("Hello ", sent.Subject);
        AssertWithout(sent, ChosenFirstName, ChosenLastName);
    }

    [Fact]
    public async Task Forgot_password_for_an_unverified_account_leaves_the_names_out()
    {
        var tenant = await factory.CreateTenantAsync();
        await StoreAsBeforeAsync(tenant, EmailMessages.AccountSetupRequested, "Hello {{first_name}}", "Dear {{first_name}} {{last_name}},\n\n{{link}}");
        var user = await factory.CreateUserAsync(tenant, emailConfirmed: false, firstName: ChosenFirstName, lastName: ChosenLastName);
        using var browser = factory.CreateBrowser();

        await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));

        var sent = await factory.Emails.WaitForAsync(user.Email!);
        Assert.Equal("Hello ", sent.Subject);
        AssertWithout(sent, ChosenFirstName, ChosenLastName);
    }

    [Fact]
    public async Task The_link_to_a_new_address_leaves_the_names_out()
    {
        var tenant = await factory.CreateTenantAsync();
        await StoreAsBeforeAsync(tenant, EmailMessages.EmailChange, "Hello {{first_name}}", "Dear {{first_name}} {{last_name}},\n\n{{link}}");
        var user = await factory.CreateUserAsync(tenant, firstName: ChosenFirstName, lastName: ChosenLastName);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        var newEmail = $"{TestData.Unique("new")}@example.test";

        await browser.SubmitFormAsync(tenant.Url("Auth/Account/ChangeEmail"), ("Input.NewEmail", newEmail), ("Input.CurrentPassword", TestData.Password));

        var sent = factory.Emails.LastSentTo(newEmail)!;
        Assert.Equal("Hello ", sent.Subject);
        AssertWithout(sent, ChosenFirstName, ChosenLastName);
    }

    [Fact]
    public async Task The_admin_api_s_password_link_to_an_unconfirmed_address_leaves_the_names_out()
    {
        var tenant = await factory.CreateTenantAsync();
        await SaveAsync(tenant, EmailMessages.PasswordReset, "Hello {{first_name}}", "Dear {{first_name}} {{last_name}},\n\n{{link}}");
        var user = await factory.CreateUserAsync(tenant, emailConfirmed: false, firstName: ChosenFirstName, lastName: ChosenLastName);
        var token = await TokenAsync(tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email",
            new { actions = new[] { "set_password" } });

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var sent = factory.Emails.LastSentTo(user.Email!)!;
        Assert.Equal("Hello ", sent.Subject);
        AssertWithout(sent, ChosenFirstName, ChosenLastName);
    }

    [Fact]
    public async Task Forgot_password_greets_a_verified_user_by_name()
    {
        var tenant = await factory.CreateTenantAsync();
        await SaveAsync(tenant, EmailMessages.PasswordResetRequested, "Hello {{first_name}}", "Dear {{first_name}} {{last_name}},\n\n{{link}}");
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();

        await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));

        var sent = await factory.Emails.WaitForAsync(user.Email!);
        Assert.Equal("Hello Ada", sent.Subject);
        Assert.StartsWith("Dear Ada Lovelace,\n\n", sent.TextBody);
    }

    [Fact]
    public async Task The_notice_to_a_verified_old_address_greets_the_user_by_name()
    {
        var tenant = await factory.CreateTenantAsync();
        await SaveAsync(tenant, EmailMessages.EmailChanged, "Hello {{first_name}}", "Dear {{first_name}} {{last_name}}, your address changed on {{changed_at}}.");
        var user = await factory.CreateUserAsync(tenant);
        var token = await TokenAsync(tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, $"users/{user.Id}",
            new { email = $"{TestData.Unique("moved")}@example.test" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var notice = factory.Emails.LastSentTo(user.Email!)!;
        Assert.Equal("Hello Ada", notice.Subject);
        Assert.StartsWith("Dear Ada Lovelace, your address changed on ", notice.TextBody);
    }

    [Theory]
    [InlineData(EmailMessages.Invitation)]
    [InlineData(EmailMessages.EmailVerification)]
    [InlineData(EmailMessages.AccountSetupRequested)]
    [InlineData(EmailMessages.EmailChange)]
    public async Task The_admin_api_refuses_names_in_an_email_to_an_unproven_address(string message)
    {
        var tenant = await factory.CreateTenantAsync();
        var token = await TokenAsync(tenant, AdminScopes.TenantManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Put, $"tenant/email-templates/{message}/en",
            new { subject = "Welcome", body = "Hello {{first_name}},\n\n{{link}}" });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        var template = await factory.UseAsync<EmailTemplateService, EmailTemplateView?>(tenant, templates => templates.GetAsync(message, "en", Cancellation));
        Assert.False(template!.Custom);
    }

    // Through the service the console and the admin API call, which accepts names in this message.
    private async Task SaveAsync(TestTenant tenant, string message, string subject, string body)
    {
        var result = await factory.UseAsync<EmailTemplateService, AdminResult>(tenant, templates =>
            templates.SaveAsync(message, "en", subject, body, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    // Straight to the store, as a template saved before ADR-0017 could be: the rules refuse it now.
    private Task StoreAsBeforeAsync(TestTenant tenant, string message, string subject, string body) =>
        factory.UseAsync<IEmailTemplateStore, bool>(tenant, async store =>
        {
            await store.SaveAsync(message, "en", subject, body, DateTimeOffset.UtcNow, Cancellation);
            return true;
        });

    private async Task<string> TokenAsync(TestTenant tenant, string scope)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scope);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, scope);
    }

    private static void AssertWithout(EmailMessage email, params string[] names) =>
        Assert.All([email.Subject, email.TextBody, email.HtmlBody], part =>
        {
            Assert.DoesNotContain("{{", part, StringComparison.Ordinal);
            Assert.All(names, name => Assert.DoesNotContain(name, part, StringComparison.Ordinal));
        });
}
