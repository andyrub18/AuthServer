using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0014: "Forgot your password?" gives every well-formed address the same answer. The link is issued during the request and its
/// email sent in the background; a verified address gets a reset, an unverified one or an invited user the link that also verifies it.
/// </summary>
public sealed class ForgotPasswordTests(AuthServerFactory factory)
{
    private const string Answer = "If an account uses this address, we&#x27;ve sent it a link to set a new password. The link works for 1 hour.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_verified_account_gets_a_reset_link_that_sets_a_new_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        Assert.Contains(Answer, await AskAsync(browser, user.Email!));

        var email = await factory.Emails.WaitForAsync(user.Email!);
        Assert.Equal("Set a new password", email.Subject);
        var link = TestData.LinkIn(email);
        var token = Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Equal(ActionPurpose.PasswordReset, token.Purpose);
        Assert.Equal(TimeSpan.FromHours(1), token.ExpiresAt - token.CreatedAt);

        const string newPassword = "Brand-new-Passw0rd";
        var set = await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", newPassword), ("Input.ConfirmPassword", newPassword));
        Assert.Contains("Password set", await set.Content.ReadAsStringAsync(Cancellation));

        using var again = factory.CreateBrowser();
        var signIn = await again.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", newPassword));
        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
    }

    [Fact]
    public async Task Unknown_and_disabled_addresses_get_the_same_answer_and_no_link()
    {
        var disabled = await factory.CreateUserAsync(factory.Tenant);
        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
        {
            await users.DisableAsync((await users.FindAsync(disabled.Id))!, Cancellation);
            return true;
        });
        var known = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var forKnown = MainSection(await AskAsync(browser, known.Email!));
        var forUnknown = MainSection(await AskAsync(browser, $"{TestData.Unique("nobody")}@example.test"));
        var forDisabled = MainSection(await AskAsync(browser, disabled.Email!));

        Assert.Contains(Answer, forKnown);
        Assert.Equal(forKnown, forUnknown);
        Assert.Equal(forKnown, forDisabled);
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, disabled.Id));
        await factory.Emails.WaitForAsync(known.Email!);
        Assert.Null(factory.Emails.LastSentTo(disabled.Email!));
    }

    [Fact]
    public async Task An_erased_user_s_address_gets_the_same_answer_and_no_link()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
            await users.EraseAsync((await users.FindAsync(user.Id))!, Cancellation));
        using var browser = factory.CreateBrowser();

        Assert.Contains(Answer, await AskAsync(browser, user.Email!));

        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task An_unverified_address_gets_the_link_that_also_verifies_it()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();

        Assert.Contains(Answer, await AskAsync(browser, user.Email!));

        var link = TestData.LinkIn(await factory.Emails.WaitForAsync(user.Email!));
        var token = Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Equal(ActionPurpose.Invitation, token.Purpose);
        Assert.Equal(TimeSpan.FromHours(1), token.ExpiresAt - token.CreatedAt);
        const string newPassword = "Brand-new-Passw0rd";
        await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", newPassword), ("Input.ConfirmPassword", newPassword));
        var signIn = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", newPassword));
        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
    }

    [Fact]
    public async Task An_invited_user_gets_the_link_that_sets_up_the_account()
    {
        var email = $"{TestData.Unique("invited")}@example.test";
        var invited = await factory.UseAsync<UserAdminService, User>(factory.Tenant, async users =>
            (await users.CreateAsync(new NewUser(email, "Ada", "Lovelace"), Cancellation)).Value!);
        using var browser = factory.CreateBrowser();

        Assert.Contains(Answer, await AskAsync(browser, email));

        var sent = await factory.Emails.WaitForAsync(email);
        Assert.Contains("also confirms this email address", sent.TextBody);
        Assert.Equal(ActionPurpose.Invitation, Assert.Single(await factory.LinksOfAsync(factory.Tenant, invited.Id)).Purpose);
    }

    [Fact]
    public async Task A_second_request_within_the_interval_sends_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await AskAsync(browser, user.Email!);
        var second = await AskAsync(browser, user.Email!);

        Assert.Contains(Answer, second);
        Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id));
        await factory.Emails.WaitForAsync(user.Email!);
    }

    [Fact]
    public async Task The_answer_doesn_t_wait_for_the_mail_server()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var held = factory.Emails.Hold(user.Email!);
        using var browser = factory.CreateBrowser();
        try
        {
            // The email is still being sent when the page answers.
            Assert.Contains(Answer, await AskAsync(browser, user.Email!));
            await held.Started.Task.WaitAsync(TimeSpan.FromSeconds(10), Cancellation);
            Assert.Null(factory.Emails.LastSentTo(user.Email!));
        }
        finally
        {
            held.Released.TrySetResult();
        }

        await factory.Emails.WaitForAsync(user.Email!);
    }

    [Fact]
    public async Task An_email_that_can_t_be_sent_gets_the_same_answer_and_its_link_is_deleted()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!);
        using var browser = factory.CreateBrowser();

        Assert.Contains(Answer, await AskAsync(browser, user.Email!));

        await TestData.EventuallyAsync(() => Task.FromResult(factory.Logs.Contains($"link for user {user.Id} couldn't be sent")));
        await TestData.EventuallyAsync(async () => (await factory.LinksOfAsync(factory.Tenant, user.Id)).Count == 0);
        Assert.False(factory.Logs.Contains(user.Email!));
    }

    [Fact]
    public async Task The_link_is_recorded_as_asked_for_by_nobody_known_even_from_a_signed_in_browser()
    {
        var someoneElse = await factory.CreateUserAsync(factory.Tenant);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, someoneElse.Email!, TestData.Password);

        await AskAsync(browser, user.Email!);

        var issued = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserLinkIssued);
        Assert.Equal((AuditActorTypes.Anonymous, null), (issued.ActorType, issued.ActorId));
        Assert.Equal("password_reset", AuditService.DataOf(issued)["purpose"]);
    }

    [Fact]
    public async Task An_address_in_the_query_string_is_ignored()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var page = factory.Tenant.Url("Auth/Account/ForgotPassword");

        var response = await browser.PostWithTokenFromAsync(page, $"{page}?Input.Email={Uri.EscapeDataString(user.Email!)}");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain(Answer, await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
    }

    private async Task<string> AskAsync(TestBrowser browser, string email)
    {
        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", email));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync(Cancellation);
    }

    // The page's own content, without the layout, whose antiforgery tokens differ from one answer to the next.
    private static string MainSection(string page)
    {
        var start = page.IndexOf("<section", StringComparison.Ordinal);
        var end = page.IndexOf("</section>", start, StringComparison.Ordinal);
        return page[start..end];
    }
}
