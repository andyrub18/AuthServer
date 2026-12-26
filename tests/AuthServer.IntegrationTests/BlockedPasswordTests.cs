using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0024: 100 wrong passwords in a row block a password, until a link sets a new one. The tests start from a count close to it.
/// (The answer's cost, one hash: <see cref="SignInLimitTests"/>.)
/// </summary>
public sealed class BlockedPasswordTests(AuthServerFactory factory)
{
    private const string Wrong = "Not-my-Passw0rd";
    private const string NewPassword = "another phrase entirely";
    private const string Blocked = "Your password is blocked after too many wrong attempts.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_100th_wrong_password_in_a_row_blocks_it_until_a_link_sets_a_new_one()
    {
        var user = await UserWithFailuresAsync(99);
        using var browser = factory.CreateBrowser();

        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong));
        var right = await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        var wrong = await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong);

        // The common answer, whose advice is the way out.
        await Limits.AssertRefusedPasswordAsync(right);
        await Limits.AssertRefusedPasswordAsync(wrong);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Equal((100, 1), await CountsAsync(user));
        var events = await EventsAsync(user);
        var blocked = Assert.Single(events, e => e.Action == AuditActions.UserPasswordBlocked);
        Assert.Equal((AuditActorTypes.Anonymous, AuditOutcomes.Success, null), (blocked.ActorType, blocked.Outcome, blocked.Data));
        Assert.Equal([AuditReasons.PasswordBlocked, AuditReasons.PasswordBlocked, AuditReasons.WrongPassword],
            events.Where(e => e.Action == AuditActions.UserSignInFailed).Select(e => e.Reason).Order(StringComparer.Ordinal));

        await SetNewPasswordAsync(browser, user);

        Assert.Equal(0, (await CountsAsync(user)).Failures);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.TypePasswordAsync(factory.Tenant, user.Email!, NewPassword)).StatusCode);
        foreach (var secret in new[] { Wrong, TestData.Password, NewPassword, user.Email! })
            Assert.False(factory.Logs.Contains(secret));
    }

    [Fact]
    public async Task It_stays_blocked_once_the_lockout_ends()
    {
        // The 100th is also the fifth since the last lockout: both start at once.
        var user = await UserWithFailuresAsync(99, lockoutCount: 4);
        using var browser = factory.CreateBrowser();

        await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong);
        var during = await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        Assert.True((await factory.StoredUserAsync(factory.Tenant, user.Id))!.LockoutEnd > TimeProvider.System.GetUtcNow());
        await ChangeAsync(user, set => set.SetProperty(u => u.LockoutEnd, (DateTimeOffset?)null));
        var after = await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        await Limits.AssertRefusedPasswordAsync(during);
        await Limits.AssertRefusedPasswordAsync(after);
        var events = await EventsAsync(user);
        Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        Assert.Single(events, e => e.Action == AuditActions.UserPasswordBlocked);
        Assert.Equal(2, events.Count(e => e.Reason == AuditReasons.PasswordBlocked));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_right_password_starts_the_count_again_even_with_a_code_to_come(bool withAuthenticator)
    {
        // No failure since the last lockout: nothing else would save the user.
        var user = await UserWithFailuresAsync(99);
        if (withAuthenticator)
            await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var right = await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong);

        Assert.Equal(HttpStatusCode.Redirect, right.StatusCode);
        Assert.Equal((1, 1), await CountsAsync(user));
    }

    [Fact]
    public async Task Wrong_passwords_sent_at_once_each_count()
    {
        var user = await UserWithFailuresAsync(97);
        var browsers = Enumerable.Range(0, 8).Select(_ => factory.CreateBrowser()).ToList();

        await Task.WhenAll(browsers.Select(browser => browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong)));

        // Three of them reach the ceiling, before the lockout's five; the others find it blocked and count nowhere.
        Assert.Equal((100, 3), await CountsAsync(user));
        var events = await EventsAsync(user);
        Assert.Single(events, e => e.Action == AuditActions.UserPasswordBlocked);
        Assert.Equal(5, events.Count(e => e.Reason == AuditReasons.PasswordBlocked));
        Assert.DoesNotContain(events, e => e.Action == AuditActions.UserLockedOut);
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task A_right_password_that_waited_while_it_was_blocked_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        HttpResponseMessage? response = null;

        await factory.QueueOnUserAsync(user.Id,
            () => ChangeAsync(user, set => set.SetProperty(u => u.FailedPasswords, 100)),
            async () => response = await browser.TypePasswordAsync(factory.Tenant, user.Email!));

        await Limits.AssertRefusedPasswordAsync(response!);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Equal((100, 0), await CountsAsync(user));
    }

    [Fact]
    public async Task Wrong_codes_don_t_count_and_a_code_still_finishes_a_sign_in_under_way()
    {
        var user = await UserWithFailuresAsync(0);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        await browser.TypeCodeAsync(factory.Tenant, Totp.WrongCode(authenticator.Key));
        Assert.Equal((0, 1), await CountsAsync(user));

        // Someone else blocks the password between this browser's two steps: its password was right.
        await ChangeAsync(user, set => set.SetProperty(u => u.FailedPasswords, 100));
        Assert.Equal(HttpStatusCode.Redirect, (await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1))).StatusCode);
    }

    [Fact]
    public async Task An_unconfirmed_account_s_blocked_password_gets_the_common_answer_and_no_link()
    {
        // The right password on an unconfirmed account is told so, with a new link: not once it's blocked, or guesses would go on.
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        await ChangeAsync(user, set => set.SetProperty(u => u.FailedPasswords, 100));
        using var browser = factory.CreateBrowser();

        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!));

        Assert.Empty(await factory.LinksOfAsync(factory.Tenant, user.Id));
        Assert.Equal(AuditReasons.PasswordBlocked, Assert.Single(await EventsAsync(user), e => e.Action == AuditActions.UserSignInFailed).Reason);
    }

    [Fact]
    public async Task A_signed_in_user_is_told_and_their_session_goes_on()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await ChangeAsync(user, set => set.SetProperty(u => u.FailedPasswords, 99));

        // The 100th says it already, and the right password after it.
        var pages = new[] { await ChangePasswordAsync(browser, Wrong), await ChangePasswordAsync(browser, TestData.Password) };

        Assert.All(pages, page => Assert.Contains(Blocked, page));
        Assert.Contains(user.Email!, await ReadAsync(await browser.GetAsync(factory.Tenant.Url("Auth"))));
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var events = await EventsAsync(user);
        var blocked = Assert.Single(events, e => e.Action == AuditActions.UserPasswordBlocked);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (blocked.ActorType, blocked.ActorId));
        Assert.Equal([AuditReasons.PasswordBlocked, AuditReasons.WrongPassword],
            events.Where(e => e.Action == AuditActions.UserReauthenticationFailed).Select(e => e.Reason).Order(StringComparer.Ordinal));
        // The password is unchanged, and only a link gets past the block.
        await SetNewPasswordAsync(browser, user);
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, NewPassword);
    }

    [Fact]
    public async Task The_console_shows_a_blocked_password_and_a_link_sent_there_ends_it()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");
        const string notice = "This user's password is blocked: it was typed wrong 100 times in a";

        Assert.DoesNotContain(notice, await ReadAsync(await browser.GetAsync(edit)));
        await ChangeAsync(user, set => set.SetProperty(u => u.FailedPasswords, 100));
        Assert.Contains(notice, await ReadAsync(await browser.GetAsync(edit)));

        await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "PasswordReset"));
        await SetNewPasswordAsync(browser, user, factory.LinkSentTo(user.Email!));
        Assert.DoesNotContain(notice, await ReadAsync(await browser.GetAsync(edit)));
    }

    [Fact]
    public async Task An_administrator_whose_password_is_blocked_can_t_act_on_another_one()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        await ChangeAsync(administrator, set => set.SetProperty(u => u.FailedPasswords, 100));
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{other.Id}");

        var page = await ReadAsync(await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable", ("YourPassword", TestData.Password)));

        Assert.Contains(Blocked + " Nothing was changed.", page);
        Assert.Equal(UserStatus.Active, (await factory.StoredUserAsync(factory.Tenant, other.Id))!.Status);
        var refused = Assert.Single(await EventsAsync(administrator), e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal((AuditReasons.PasswordBlocked, other.Id.ToString()), (refused.Reason, AuditService.DataOf(refused)["target"]));
    }

    [Fact]
    public async Task A_user_who_has_no_password_yet_has_none_to_block()
    {
        var user = await UserWithFailuresAsync(99);
        await ChangeAsync(user, set => set.SetProperty(u => u.PasswordHash, (string?)null));
        using var browser = factory.CreateBrowser();

        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong));

        // The lockout still counts: it's what holds back guesses once they set one.
        Assert.Equal((99, 1), await CountsAsync(user));
        Assert.DoesNotContain(await EventsAsync(user), e => e.Action == AuditActions.UserPasswordBlocked);
    }

    [Fact]
    public async Task The_README_s_command_unblocks_a_password_when_no_email_can_be_sent()
    {
        var user = await UserWithFailuresAsync(100);
        using var browser = factory.CreateBrowser();
        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!));

        await using (var connection = new NpgsqlConnection(factory.SuperuserConnectionString))
        {
            await connection.OpenAsync(Cancellation);
            await using var unblock = new NpgsqlCommand($"UPDATE auth.users SET failed_passwords = 0 WHERE id = '{user.Id}'", connection);
            Assert.Equal(1, await unblock.ExecuteNonQueryAsync(Cancellation));
        }

        Assert.Equal(HttpStatusCode.Redirect, (await browser.TypePasswordAsync(factory.Tenant, user.Email!)).StatusCode);
    }

    private async Task<User> UserWithFailuresAsync(int failures, int lockoutCount = 0)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await ChangeAsync(user, set => set.SetProperty(u => u.FailedPasswords, failures).SetProperty(u => u.AccessFailedCount, lockoutCount));
        return user;
    }

    private Task ChangeAsync(User user, Action<Microsoft.EntityFrameworkCore.Query.UpdateSettersBuilder<User>> set) =>
        factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, async db =>
        {
            Assert.Equal(1, await db.Users.Where(u => u.Id == user.Id).ExecuteUpdateAsync(set, Cancellation));
            return 1;
        });

    private async Task<(int Failures, int LockoutCount)> CountsAsync(User user)
    {
        var stored = (await factory.StoredUserAsync(factory.Tenant, user.Id))!;
        return (stored.FailedPasswords, stored.AccessFailedCount);
    }

    private Task<List<AuditEvent>> EventsAsync(User user) => factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));

    private async Task SetNewPasswordAsync(TestBrowser browser, User user, string? link = null)
    {
        if (link is null)
        {
            await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));
            link = TestData.LinkIn(await factory.Emails.WaitForAsync(user.Email!));
        }

        var set = await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", NewPassword), ("Input.ConfirmPassword", NewPassword));
        Assert.Contains("Password set", await ReadAsync(set));
    }

    private async Task<string> ChangePasswordAsync(TestBrowser browser, string current) => await ReadAsync(await browser.SubmitFormAsync(
        factory.Tenant.Url("Auth/Account/ChangePassword"),
        ("Input.CurrentPassword", current), ("Input.NewPassword", NewPassword), ("Input.ConfirmPassword", NewPassword)));

    private static async Task<string> ReadAsync(HttpResponseMessage response) =>
        WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Cancellation));
}
