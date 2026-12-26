using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0022: passwords sent at once are taken one after the other, so each wrong one counts toward lockout. A password's hash is
/// checked before the user's row is held; what the attempt is worth is decided on the user as they are once it is.
/// (Codes: <see cref="TwoStepSignInTests"/>. A change that lands meanwhile: <see cref="ChangesMeetingAttemptsTests"/>.)
/// </summary>
public sealed class AttemptsAtOnceTests(AuthServerFactory factory)
{
    private const int Attempts = 12;
    private const string Wrong = "Not-my-Passw0rd";
    private const string LockedOut = "Too many failed attempts";
    private const string Invalid = "Invalid email or password.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Wrong_passwords_sent_at_once_lock_the_account(bool emailConfirmed)
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed);
        var browsers = Enumerable.Range(0, Attempts).Select(_ => factory.CreateBrowser()).ToList();

        var pages = await Task.WhenAll(browsers.Select(async browser => await ReadAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong))));
        var right = await ReadAsync(await browsers[0].TypePasswordAsync(factory.Tenant, user.Email!));

        // The fifth locks it, and no page says so (ADR-0023), not even to the right password.
        Assert.All(pages.Append(right), page => Assert.Contains(Invalid, page));
        Assert.All(pages.Append(right), page => Assert.DoesNotContain(LockedOut, page));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        await AssertFiveCountedAsync(user, AuditActions.UserSignInFailed, Attempts + 1);
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task Wrong_current_passwords_sent_at_once_lock_the_account()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var pages = await Task.WhenAll(Enumerable.Range(0, Attempts).Select(async _ => await ReadAsync(await browser.SubmitFormAsync(
            factory.Tenant.Url("Auth/Account/ChangePassword"),
            ("Input.CurrentPassword", Wrong), ("Input.NewPassword", "another phrase entirely"), ("Input.ConfirmPassword", "another phrase entirely")))));

        Assert.Equal(Attempts - 4, pages.Count(page => page.Contains(LockedOut, StringComparison.Ordinal)));
        await AssertFiveCountedAsync(user, AuditActions.UserReauthenticationFailed, Attempts);
    }

    [Fact]
    public async Task A_right_password_that_waited_while_the_account_was_locked_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);

        var response = await SignInAfterAsync(user, (users, stored) =>
            users.SetLockoutEndDateAsync(stored, TimeProvider.System.GetUtcNow().AddMinutes(5)));

        Assert.Contains(Invalid, await ReadAsync(response));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Contains(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSignInFailed && e.Reason == AuditReasons.LockedOut);
    }

    [Fact]
    public async Task A_right_password_that_waited_while_it_was_changed_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);

        var response = await SignInAfterAsync(user, (users, stored) =>
            users.ChangePasswordAsync(stored, TestData.Password, "another phrase entirely"));

        Assert.Contains(Invalid, await ReadAsync(response));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Equal(1, (await factory.StoredUserAsync(factory.Tenant, user.Id))!.AccessFailedCount);
    }

    [Fact]
    public async Task A_right_password_that_waited_while_the_user_was_disabled_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);

        var response = await SignInAfterAsync(user, (users, stored) =>
        {
            stored.DisabledAt = TimeProvider.System.GetUtcNow();
            return users.UpdateAsync(stored);
        });

        Assert.Contains(Invalid, await ReadAsync(response));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Theory]
    [InlineData(false, 0)]
    [InlineData(true, 3)]
    public async Task The_right_password_resets_the_count_unless_a_code_is_still_to_come(bool withAuthenticator, int expected)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        if (withAuthenticator)
            await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        for (var attempt = 0; attempt < 3; attempt++)
            await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong);
        Assert.Equal(3, (await factory.StoredUserAsync(factory.Tenant, user.Id))!.AccessFailedCount);

        var response = await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(expected, (await factory.StoredUserAsync(factory.Tenant, user.Id))!.AccessFailedCount);
    }

    // Signs in with the right password while the change waits for the user's row: the request checks the hash, then waits behind it.
    private async Task<HttpResponseMessage> SignInAfterAsync(User user, Func<UserManager<User>, User, Task<IdentityResult>> change)
    {
        using var browser = factory.CreateBrowser();
        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            async () => Assert.True((await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
                await change(users, (await users.FindByIdAsync(user.Id.ToString()))!))).Succeeded),
            async () => response = await browser.TypePasswordAsync(factory.Tenant, user.Email!));
        return response!;
    }

    // Five wrong ones, one of which locked the account; every other attempt found it locked.
    private async Task AssertFiveCountedAsync(User user, string action, int attempts)
    {
        Assert.True((await factory.StoredUserAsync(factory.Tenant, user.Id))!.LockoutEnd > TimeProvider.System.GetUtcNow());
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        var reasons = events.Where(e => e.Action == action).Select(e => e.Reason).ToList();
        Assert.Equal(5, reasons.Count(reason => reason == AuditReasons.WrongPassword));
        Assert.Equal(attempts - 5, reasons.Count(reason => reason == AuditReasons.LockedOut));
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
