using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0014: the sign-in page sends an unconfirmed account a new confirmation link once its password is right, at most once per
/// interval. Nothing sends one to an address typed alone.
/// </summary>
public sealed class ConfirmationLinkTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_right_password_sends_an_unconfirmed_account_a_new_link_that_confirms_it()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();

        Assert.Contains("We&#x27;ve sent you a new link.", await SignInAsync(browser, user.Email!, TestData.Password));

        var link = factory.LinkSentTo(user.Email!);
        Assert.Contains("Confirm the email address of your account at ", factory.Emails.LastSentTo(user.Email!)!.TextBody);
        Assert.Equal(ActionPurpose.EmailVerification, Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id)).Purpose);
        await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"), ("Token", TestData.SecretOf(link)));
        var signIn = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(HttpStatusCode.Redirect, signIn.StatusCode);
        var issued = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserLinkIssued);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (issued.ActorType, issued.ActorId));
    }

    [Fact]
    public async Task An_address_an_administrator_changed_still_gets_a_confirmation_link_after_the_right_password()
    {
        // ADR-0019: since registration sets no password, these are the accounts the sign-in page's link is for.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("changed")}@example.test";
        var changed = await factory.UseAsync<UserAdminService, Core.AdminResult<User>>(factory.Tenant, async users =>
            await users.UpdateAsync((await users.FindAsync(user.Id))!, new UserChanges(Email: newEmail), Cancellation));
        Assert.True(changed.Succeeded, string.Join(" ", changed.Errors));
        Assert.False(changed.Value!.EmailConfirmed);
        using var browser = factory.CreateBrowser();

        Assert.Contains("We&#x27;ve sent you a new link.", await SignInAsync(browser, newEmail, TestData.Password));

        Assert.Contains("Confirm the email address of your account at ", factory.Emails.LastSentTo(newEmail)!.TextBody);
        Assert.Equal(ActionPurpose.EmailVerification, Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id)).Purpose);
    }

    [Fact]
    public async Task A_wrong_password_sends_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();

        Assert.Contains("Invalid email or password.", await SignInAsync(browser, user.Email!, "Wrong-Passw0rd"));

        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Null(factory.Emails.LastSentTo(user.Email!));
    }

    [Fact]
    public async Task A_locked_account_gets_no_link_even_with_the_right_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();
        for (var attempt = 0; attempt < 5; attempt++)
            await SignInAsync(browser, user.Email!, "Wrong-Passw0rd");

        Assert.Contains("Invalid email or password.", await SignInAsync(browser, user.Email!, TestData.Password));
        Assert.True((await factory.StoredUserAsync(factory.Tenant, user.Id))!.LockoutEnd > TimeProvider.System.GetUtcNow());

        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task A_disabled_account_gets_the_common_answer_and_no_link_even_with_the_right_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
        {
            await users.DisableAsync((await users.FindAsync(user.Id))!, Cancellation);
            return true;
        });
        using var browser = factory.CreateBrowser();

        Assert.Contains("Invalid email or password.", await SignInAsync(browser, user.Email!, TestData.Password));

        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Empty(factory.Emails.SentTo(user.Email!));
    }

    [Fact]
    public async Task Within_the_interval_the_earlier_email_holds_the_link()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();
        await SignInAsync(browser, user.Email!, TestData.Password);

        var again = await SignInAsync(browser, user.Email!, TestData.Password);

        Assert.Contains("Confirm your email address before signing in. The link is in the email we sent you.", again);
        Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Single(factory.Emails.SentTo(user.Email!));
    }

    [Fact]
    public async Task A_link_that_can_t_be_sent_is_said_and_deleted_so_the_next_attempt_tries_again()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        factory.Emails.Refuse(user.Email!);
        using var browser = factory.CreateBrowser();

        Assert.Contains("We couldn&#x27;t send a new link", await SignInAsync(browser, user.Email!, TestData.Password));
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));

        // The unsent link held nothing back.
        Assert.Contains("We couldn&#x27;t send a new link", await SignInAsync(browser, user.Email!, TestData.Password));
        Assert.False(factory.Logs.Contains(user.Email!));
        Assert.True(factory.Logs.Contains($"link for user {user.Id} couldn't be sent"));
    }

    private async Task<string> SignInAsync(TestBrowser browser, string email, string password)
    {
        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", email), ("Input.Password", password));
        return await response.Content.ReadAsStringAsync(Cancellation);
    }
}
