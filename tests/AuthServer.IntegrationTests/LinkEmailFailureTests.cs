using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0013: when an emailed link can't be sent, the log names the user's id, the link's purpose and the exception's type, never
/// the mail server's answer, which quotes the address. The console, the admin API and registration say the email wasn't sent, and
/// the unsent link is deleted (ADR-0014); tenant creation keeps its error page.
/// </summary>
public sealed class LinkEmailFailureTests(AuthServerFactory factory)
{
    private const string NotSent = "The email couldn&#x27;t be sent";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_link_the_console_can_t_send_is_reported_on_the_user_s_page()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!);
        using var browser = await SignInAsAdministratorAsync();
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");

        var response = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "PasswordReset"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(NotSent, await response.Content.ReadAsStringAsync(Cancellation));
        AssertLoggedByIdAlone(user);
    }

    [Fact]
    public async Task An_invitation_the_console_can_t_send_leaves_the_user_to_invite_again_from_their_page()
    {
        var email = $"{TestData.Unique("invited")}@example.test";
        factory.Emails.Refuse(email);
        using var browser = await SignInAsAdministratorAsync();

        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Users/Invite"), ("Input.Email", email));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = await response.Content.ReadAsStringAsync(Cancellation);
        var invited = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
        Assert.Equal(UserStatus.Invited, invited!.Status);
        Assert.Contains("the invitation couldn't be sent", page);
        Assert.Contains($"Users/Edit/{invited.Id}", page);
        AssertLoggedByIdAlone(invited);
    }

    [Fact]
    public async Task A_link_the_admin_api_can_t_send_answers_email_not_sent()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email",
            new { actions = new[] { "set_password" } });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("email.not_sent", await AdminApi.ProblemCodeAsync(response));
        Assert.True(response.Headers.CacheControl?.NoStore);
        AssertLoggedByIdAlone(user);
    }

    [Fact]
    public async Task A_sender_that_times_out_gets_the_same_answer()
    {
        // A sender built on HttpClient gives up with a TaskCanceledException: that's a failure to send, not the caller going away.
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!, _ => new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout."));
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email",
            new { actions = new[] { "set_password" } });

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.Equal("email.not_sent", await AdminApi.ProblemCodeAsync(response));
        Assert.True(factory.Logs.Contains($"link for user {user.Id} couldn't be sent (System.Threading.Tasks.TaskCanceledException)"));
    }

    [Fact]
    public async Task A_registration_email_that_can_t_be_sent_points_to_forgot_password_which_sends_a_link_at_once()
    {
        var email = $"{TestData.Unique("new")}@example.test";
        factory.Emails.Refuse(email);
        using var browser = factory.CreateBrowser();

        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Register"),
            ("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"), ("Input.Email", email));

        // ADR-0019: the account has no password, so the sign-in page can't send a link; "forgot password" does.
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains("we couldn&#x27;t send the email to choose your password. Get a new link below.", page);
        Assert.Contains($"href=\"{factory.Tenant.Url("Auth/Account/ForgotPassword")}\"", page);
        var registered = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
        AssertLoggedByIdAlone(registered!);
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, registered!.Id));

        // The failed link was deleted, so it doesn't hold back the next one through the interval (ADR-0014).
        factory.Emails.Accept(email);
        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", email));

        var sent = await factory.Emails.WaitForAsync(email);
        Assert.Equal("Set a password", sent.Subject);
        Assert.Equal(ActionPurpose.Invitation, Assert.Single(await factory.LinksOfAsync(factory.Tenant, registered.Id)).Purpose);
    }

    [Fact]
    public async Task A_link_that_can_t_be_sent_is_deleted()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!);
        using var browser = await SignInAsAdministratorAsync();
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");

        await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "PasswordReset"));

        // Nobody holds its secret (ADR-0014); its event stays.
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Contains(await factory.AuditEventsAboutAsync(factory.Tenant, Core.Audit.AuditSubject.User(user.Id)),
            e => e.Action == Core.Audit.AuditActions.UserLinkIssued);
    }

    [Fact]
    public async Task A_first_administrator_s_invitation_that_can_t_be_sent_keeps_the_address_out_of_the_logs()
    {
        var email = $"{TestData.Unique("first")}@example.test";
        factory.Emails.Refuse(email);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];

        var response = await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Unreachable"), ("Input.SignUp", nameof(Core.Tenancy.SignUpMode.Closed)),
            ("Input.AdministratorEmail", email));

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        var tenant = await factory.FindTenantAsync(slug);
        var administrator = await factory.UseAsync<UserAdminService, User?>(tenant, users => users.FindByEmailAsync(email));
        AssertLoggedByIdAlone(administrator!);
    }

    [Fact]
    public async Task A_link_whose_email_can_t_be_composed_is_deleted()
    {
        await using var server = WithUnreadableTemplates(TestData.Unique("Templates out of reach"));
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = AuthServerFactory.CreateBrowser(server);

        // The right password on an unconfirmed account issues a new confirmation link (ADR-0014), whose email can't be written.
        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"),
            ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Empty(factory.Emails.SentTo(user.Email!));
    }

    [Fact]
    public async Task A_forgot_password_link_whose_email_can_t_be_composed_is_deleted_and_logged_by_id()
    {
        // Its own text: the logs are every test's, and a failure in a request is logged with its message.
        var failure = TestData.Unique("Templates out of reach");
        await using var server = WithUnreadableTemplates(failure);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = AuthServerFactory.CreateBrowser(server);

        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));

        // The background sender composes the email (ADR-0016): its failure is logged and its link deleted, as a send's is.
        await TestData.EventuallyAsync(() => Task.FromResult(factory.Logs.Contains($"link for user {user.Id} couldn't be sent")));
        await TestData.EventuallyAsync(async () => (await factory.LinksOfAsync(factory.Tenant, user.Id)).Count == 0);
        Assert.Empty(factory.Emails.SentTo(user.Email!));
        Assert.False(factory.Logs.Contains(failure));
    }

    // A second server on the same database whose templates can't be read, as when their table can't be reached.
    private WebApplicationFactory<Program> WithUnreadableTemplates(string failure) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.AddScoped<IEmailTemplateStore>(_ => new UnreadableTemplates(failure))));

    private sealed class UnreadableTemplates(string failure) : IEmailTemplateStore
    {
        public Task<EmailTemplate?> FindAsync(string message, string language, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException(failure);

        public Task<IReadOnlyList<EmailTemplate>> ListAsync(CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException(failure);

        public Task SaveAsync(string message, string language, string subject, string body, DateTimeOffset updatedAt, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException(failure);

        public Task<bool> DeleteAsync(string message, string language, CancellationToken cancellationToken = default) =>
            throw new InvalidOperationException(failure);
    }

    // The mail server's answer quotes the address: it must reach no log, not even inside a logged exception.
    private void AssertLoggedByIdAlone(User user)
    {
        Assert.False(factory.Logs.Contains(user.Email!));
        Assert.True(factory.Logs.Contains($"link for user {user.Id} couldn't be sent"));
    }

    private async Task<TestBrowser> SignInAsAdministratorAsync()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        return browser;
    }
}
