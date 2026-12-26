using System.Net;
using AuthServer.AspNetCore;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0014: users change their own password and email address from the account page, each after typing their current password.
/// A password change keeps this browser signed in and ends every other session; a new address replaces the old one only once a
/// link sent to it is used, and the old address is told.
/// </summary>
public sealed class AccountPageTests(AuthServerFactory factory)
{
    private const string NewPassword = "Brand-new-Passw0rd";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string ChangePasswordUrl => factory.Tenant.Url("Auth/Account/ChangePassword");

    private string ChangeEmailUrl => factory.Tenant.Url("Auth/Account/ChangeEmail");

    [Fact]
    public async Task The_account_pages_need_a_session()
    {
        using var browser = factory.CreateBrowser();

        foreach (var url in new[] { ChangePasswordUrl, ChangeEmailUrl })
        {
            var response = await browser.GetAsync(url);
            Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
            Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
        }
    }

    [Fact]
    public async Task Changing_the_password_keeps_this_browser_s_session_and_ends_the_others()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var here = factory.CreateBrowser();
        using var elsewhere = factory.CreateBrowser();
        await here.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var thisSession = Assert.Single(await SessionsOfAsync(user)).Id;
        await elsewhere.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var changed = await ChangePasswordAsync(here, TestData.Password, NewPassword);

        Assert.Equal(HttpStatusCode.Redirect, changed.StatusCode);
        var account = await here.GetAsync(Oidc.PathOf(changed.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, account.StatusCode);
        Assert.Contains("Your password is changed.", await account.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(thisSession, Assert.Single(await SessionsOfAsync(user)).Id);
        Assert.Equal(HttpStatusCode.Redirect, (await elsewhere.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);

        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, NewPassword);
        var withOld = await later.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Contains("Invalid email or password.", await withOld.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task A_copy_of_this_browser_s_cookie_from_before_a_password_change_ends_the_session_at_once()
    {
        // Identity's own interval: the stamp check waits 30 minutes, so only the session check can stop the copy in time.
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureServices(services =>
            services.Configure<SecurityStampValidatorOptions>(
                AuthServerDefaults.AuthenticationScheme, options => options.ValidationInterval = TimeSpan.FromMinutes(30))));
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var here = AuthServerFactory.CreateBrowser(server);
        await here.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        using var copy = AuthServerFactory.CreateBrowser(server);
        copy.Cookies.Add(here.Cookies.GetAllCookies());
        Assert.Equal(HttpStatusCode.OK, (await copy.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);

        await ChangePasswordAsync(here, TestData.Password, NewPassword);
        Assert.Equal(HttpStatusCode.OK, (await here.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);

        // No code, so no refresh token carrying the new stamp. The first refusal ends the session, so it's the one that counts.
        var authorize = await copy.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", Pkce.Create(), prompt: "none"));
        Assert.Equal("login_required", Oidc.RedirectParameters(authorize, client)["error"]);

        // Someone used a copy of the session: it ends for both, and its owner signs in again with the new password.
        Assert.Empty(await SessionsOfAsync(user));
        Assert.Equal(HttpStatusCode.Redirect, (await here.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
    }

    [Fact]
    public async Task After_a_password_change_apps_can_t_refresh_but_sign_in_again_without_a_password()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        await ChangePasswordAsync(browser, TestData.Password, NewPassword);

        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        var again = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));
        Oidc.CodeFrom(again, client);
    }

    [Fact]
    public async Task A_password_change_is_recorded_with_the_sessions_it_ended()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var here = factory.CreateBrowser();
        using var elsewhere = factory.CreateBrowser();
        await here.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await elsewhere.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        await ChangePasswordAsync(here, TestData.Password, NewPassword);

        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        var changed = Assert.Single(events, e => e.Action == AuditActions.UserPasswordChanged);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (changed.ActorType, changed.ActorId));
        var ended = AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.UserSessionsEnded));
        Assert.Equal(("password_changed", "1"), (ended["cause"], ended["count"]));
    }

    [Fact]
    public async Task A_wrong_current_password_is_refused_counted_and_recorded()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        for (var attempt = 0; attempt < 4; attempt++)
            Assert.Contains("That isn&#x27;t your current password.", await ReadAsync(await ChangePasswordAsync(browser, "Wrong-Passw0rd", NewPassword)));
        var locking = await ReadAsync(await ChangePasswordAsync(browser, "Wrong-Passw0rd", NewPassword));

        Assert.Contains("Too many failed attempts", locking);
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        var refusals = events.Where(e => e.Action == AuditActions.UserReauthenticationFailed).ToList();
        Assert.Equal(5, refusals.Count);
        Assert.All(refusals, refusal => Assert.Equal(
            new Dictionary<string, string> { ["action"] = "change_password" }, AuditService.DataOf(refusal)));
        Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        Assert.DoesNotContain(events, e => e.Action == AuditActions.UserPasswordChanged);
    }

    [Fact]
    public async Task A_new_password_the_rules_refuse_changes_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var page = await ReadAsync(await ChangePasswordAsync(browser, TestData.Password, "short"));

        Assert.Contains("Use at least 15 characters.", page);
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task Passwords_in_the_query_string_are_ignored()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var url = $"{ChangePasswordUrl}?Input.CurrentPassword={TestData.Password}&Input.NewPassword={NewPassword}&Input.ConfirmPassword={NewPassword}";

        var response = await browser.SubmitFormAsync(url);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task A_new_address_takes_over_only_once_its_link_is_used()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("new")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var page = await ReadAsync(await ChangeEmailAsync(browser, newEmail, TestData.Password));

        Assert.Contains($"We&#x27;ve sent a link to <strong>{newEmail}</strong>", page);
        var sent = factory.Emails.LastSentTo(newEmail);
        Assert.Equal("Confirm your new email address", sent?.Subject);
        var token = Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Equal((ActionPurpose.EmailChange, newEmail), (token.Purpose, token.NewEmail));
        Assert.Equal(TimeSpan.FromDays(1), token.ExpiresAt - token.CreatedAt);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task Using_the_link_changes_the_address_ends_every_session_and_tells_the_old_address()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("new")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await ChangeEmailAsync(browser, newEmail, TestData.Password);
        var link = factory.LinkSentTo(newEmail);

        // Whoever holds the link learns the new address only: it may not be the account's owner.
        var shown = await ReadAsync(await browser.GetAsync(link));
        Assert.Contains($"Make <strong>{newEmail}</strong> your account&#x27;s email address", shown);
        Assert.DoesNotContain(user.Email!, shown);
        var used = await ReadAsync(await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"), ("Token", TestData.SecretOf(link))));

        Assert.Contains("Email address changed", used);
        Assert.Equal("Your email address was changed", factory.Emails.LastSentTo(user.Email!)?.Subject);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        Assert.Empty(await SessionsOfAsync(user));
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, newEmail, TestData.Password);
        var withOld = await later.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Contains("Invalid email or password.", await ReadAsync(withOld));

        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        var changed = Assert.Single(events, e => e.Action == AuditActions.UserEmailChanged);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (changed.ActorType, changed.ActorId));
        Assert.Equal(new Dictionary<string, string> { ["notice"] = "sent" }, AuditService.DataOf(changed));
        Assert.Equal("email_changed", AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.UserSessionsEnded))["cause"]);
        Assert.Null(Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id)).NewEmail);
        Assert.False(factory.Logs.Contains(newEmail));
    }

    [Fact]
    public async Task An_address_another_account_has_gets_the_same_answer_and_its_link_is_refused()
    {
        var other = await factory.CreateUserAsync(factory.Tenant);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        // The signed-in user learns nothing about the other account.
        Assert.Contains($"We&#x27;ve sent a link to <strong>{other.Email}</strong>", await ReadAsync(await ChangeEmailAsync(browser, other.Email!, TestData.Password)));

        var link = factory.LinkSentTo(other.Email!);
        var used = await ReadAsync(await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"), ("Token", TestData.SecretOf(link))));
        Assert.Contains("This address is used by another account.", used);
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task An_address_taken_after_the_link_was_sent_is_refused_when_the_link_is_used()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("new")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await ChangeEmailAsync(browser, newEmail, TestData.Password);
        var link = factory.LinkSentTo(newEmail);
        await factory.CreateUserAsync(factory.Tenant, email: newEmail);

        var used = await ReadAsync(await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"), ("Token", TestData.SecretOf(link))));

        Assert.Contains("This address is used by another account.", used);
        Assert.Equal(user.Email, (await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindAsync(user.Id)))!.Email);
    }

    [Fact]
    public async Task A_password_change_voids_a_pending_email_change()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("new")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await ChangeEmailAsync(browser, newEmail, TestData.Password);
        var link = factory.LinkSentTo(newEmail);

        await ChangePasswordAsync(browser, TestData.Password, NewPassword);

        Assert.Contains("Link not valid", await ReadAsync(await browser.GetAsync(link)));
    }

    [Fact]
    public async Task Changing_the_address_needs_the_current_password_and_records_a_refusal()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("new")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var page = await ReadAsync(await ChangeEmailAsync(browser, newEmail, "Wrong-Passw0rd"));

        Assert.Contains("That isn&#x27;t your current password.", page);
        Assert.Null(factory.Emails.LastSentTo(newEmail));
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        var refusal = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal(new Dictionary<string, string> { ["action"] = "change_email" }, AuditService.DataOf(refusal));
    }

    [Fact]
    public async Task The_same_address_is_refused()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var page = await ReadAsync(await ChangeEmailAsync(browser, user.Email!.ToUpperInvariant(), TestData.Password));

        Assert.Contains("That&#x27;s already your address.", page);
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task A_second_change_within_the_interval_sends_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var first = $"{TestData.Unique("first")}@example.test";
        var second = $"{TestData.Unique("second")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await ChangeEmailAsync(browser, first, TestData.Password);

        var page = await ReadAsync(await ChangeEmailAsync(browser, second, TestData.Password));

        Assert.Contains("You asked to change your address a few minutes ago.", page);
        Assert.Null(factory.Emails.LastSentTo(second));
        Assert.Equal(first, Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id)).NewEmail);
    }

    [Fact]
    public async Task A_link_that_can_t_be_sent_to_the_new_address_is_said_and_deleted()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var newEmail = $"{TestData.Unique("new")}@example.test";
        factory.Emails.Refuse(newEmail);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var page = await ReadAsync(await ChangeEmailAsync(browser, newEmail, TestData.Password));

        Assert.Contains("The email couldn&#x27;t be sent: try again later.", page);
        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.False(factory.Logs.Contains(newEmail));
        Assert.True(factory.Logs.Contains($"link for user {user.Id} couldn't be sent"));
    }

    private Task<HttpResponseMessage> ChangePasswordAsync(TestBrowser browser, string current, string replacement) =>
        browser.SubmitFormAsync(ChangePasswordUrl,
            ("Input.CurrentPassword", current), ("Input.NewPassword", replacement), ("Input.ConfirmPassword", replacement));

    private Task<HttpResponseMessage> ChangeEmailAsync(TestBrowser browser, string newEmail, string password) =>
        browser.SubmitFormAsync(ChangeEmailUrl, ("Input.NewEmail", newEmail), ("Input.CurrentPassword", password));

    private Task<IReadOnlyList<Session>> SessionsOfAsync(User user) =>
        factory.UseAsync<SessionService, IReadOnlyList<Session>>(factory.Tenant, sessions => sessions.ListActiveAsync(user.Id, Cancellation));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
