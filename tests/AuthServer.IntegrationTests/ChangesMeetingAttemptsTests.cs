using System.Net;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// A change to a user and an attempt that waits for the user's row at the same time (ADR-0021, ADR-0022). The attempt reads the
/// user again once it holds the row, so it must not go on with what the change made of them; and the failure it counts must not
/// stop the change halfway.
/// </summary>
public sealed class ChangesMeetingAttemptsTests(AuthServerFactory factory)
{
    private const string Wrong = "Not-my-Passw0rd";
    private const string NewPassword = "another phrase entirely";
    private const string Expired = "This step has expired. Sign in again.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>What an administrator or an emailed link does to the user while an attempt waits.</summary>
    public enum Change
    {
        Disable,
        ResetPassword,
        SignOutEverywhere,
    }

    [Theory]
    [InlineData(Change.Disable)]
    [InlineData(Change.ResetPassword)]
    [InlineData(Change.SignOutEverywhere)]
    public async Task A_code_that_waited_while_the_user_changed_opens_nothing(Change change)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        var apply = await PrepareAsync(factory.Tenant, user, change);

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id, apply,
            async () => response = await browser.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[0]));

        Assert.Contains(Expired, await ReadAsync(response!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        // The code wasn't looked at: not spent, not counted.
        Assert.Equal(AuthenticatorService.RecoveryCodeCount, await RemainingCodesAsync(user));
        Assert.Equal(0, (await StoredAsync(user)).AccessFailedCount);
        Assert.DoesNotContain(await EventsAsync(factory.Tenant, user), e => e.Action is AuditActions.UserSignInFailed or AuditActions.UserSignedIn);
    }

    [Theory]
    [InlineData(Change.Disable)]
    [InlineData(Change.ResetPassword)]
    public async Task A_setup_at_sign_in_that_waited_while_the_user_changed_stores_nothing(Change change)
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await ReadAsync(await browser.GetAsync(setupUrl)));
        var apply = await PrepareAsync(tenant, user, change);

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id, apply,
            async () => response = await browser.PostWithTokenFromAsync(
                tenant.Url("Auth/Account/Login"), setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key))));

        Assert.Contains(Expired, await ReadAsync(response!));
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
        Assert.DoesNotContain(await EventsAsync(tenant, user), e => e.Action is AuditActions.UserMfaEnabled or AuditActions.UserSignedIn);
    }

    [Fact]
    public async Task A_setup_at_sign_in_that_waited_while_the_account_was_locked_stores_nothing()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await ReadAsync(await browser.GetAsync(setupUrl)));

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.UseAsync<UserManager<User>, IdentityResult>(tenant, async users => await users.SetLockoutEndDateAsync(
                (await users.FindByIdAsync(user.Id.ToString()))!, TimeProvider.System.GetUtcNow().AddMinutes(5))),
            async () => response = await browser.PostWithTokenFromAsync(
                tenant.Url("Auth/Account/Login"), setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key))));

        Assert.Contains("Too many failed attempts", await ReadAsync(response!));
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
    }

    // The page checks the password, then the code: with an authenticator the reset lands between the two.
    [Fact]
    public async Task An_email_change_asked_while_the_password_is_reset_sends_no_link()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        var newEmail = $"{TestData.Unique("other")}@example.test";
        var reset = await PrepareAsync(factory.Tenant, user, Change.ResetPassword);

        HttpResponseMessage? page = null;
        await factory.QueueOnUserAsync(user.Id,
            async () => page = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ChangeEmail"),
                ("Input.NewEmail", newEmail), ("Input.CurrentPassword", TestData.Password), ("Input.Code", authenticator.RecoveryCodes[0])),
            reset);

        AssertSentToSignIn(page!);
        Assert.Null(factory.Emails.LastSentTo(newEmail));
        Assert.Equal(AuthenticatorService.RecoveryCodeCount, await RemainingCodesAsync(user));
    }

    // One answer for a right and a wrong password: a session that has ended doesn't learn which it was. The wrong one still counts.
    [Theory]
    [InlineData(TestData.Password, 0)]
    [InlineData(Wrong, 1)]
    public async Task An_email_change_asked_while_the_sessions_end_sends_no_link(string password, int counted)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var newEmail = $"{TestData.Unique("other")}@example.test";
        var signOut = await PrepareAsync(factory.Tenant, user, Change.SignOutEverywhere);

        HttpResponseMessage? page = null;
        await factory.QueueOnUserAsync(user.Id, signOut,
            async () => page = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ChangeEmail"),
                ("Input.NewEmail", newEmail), ("Input.CurrentPassword", password)));

        AssertSentToSignIn(page!);
        Assert.Null(factory.Emails.LastSentTo(newEmail));
        Assert.Equal(counted, (await StoredAsync(user)).AccessFailedCount);
    }

    // What the account pages do after the password and the code: each on a user read before the reset, as a page's request holds.
    [Fact]
    public async Task A_change_to_one_s_own_second_factor_that_waited_while_the_password_was_reset_does_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var before = await StoredAsync(user);
        var kept = Guid.CreateVersion7();
        var reset = await PrepareAsync(factory.Tenant, user, Change.ResetPassword);

        IReadOnlyList<string>? codes = ["not asked yet"];
        AuthenticatorRemoval? removed = null;
        AuthenticatorSetup? setup = null;
        await factory.QueueOnUserAsync(user.Id, reset,
            () => AsReadBeforeAsync(async (authenticators, read) => codes = await authenticators.NewRecoveryCodesAsync(read)),
            () => AsReadBeforeAsync(async (authenticators, read) => removed = await authenticators.RemoveAsync(read, kept)),
            () => AsReadBeforeAsync(async (authenticators, read) =>
            {
                var key = authenticators.NewKey();
                setup = await authenticators.EnableAsync(read, key, Totp.Code(key), kept);
            }));

        Assert.Null(codes);
        Assert.Equal(AuthenticatorRemoval.Stale, removed);
        Assert.Equal(SetupOutcome.Stale, setup!.Outcome);
        Assert.Empty(setup.RecoveryCodes);
        Assert.True((await StoredAsync(user)).TwoFactorEnabled);
        var events = await EventsAsync(factory.Tenant, user);
        Assert.Single(events, e => e.Action == AuditActions.UserMfaEnabled);
        Assert.DoesNotContain(events, e => e.Action is AuditActions.UserMfaRemoved or AuditActions.UserRecoveryCodesGenerated);

        Task AsReadBeforeAsync(Func<AuthenticatorService, User, Task> act) =>
            factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
            {
                var read = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!;
                Assert.Equal(before.SecurityStamp, read.SecurityStamp);
                await act(services.GetRequiredService<AuthenticatorService>(), read);
                return true;
            });
    }

    // Each change saves the user, then ends their sessions, which saves them again: the wrong password is counted between the two.
    [Theory]
    [InlineData(ActionPurpose.PasswordReset, AuditActions.UserPasswordSet)]
    [InlineData(ActionPurpose.EmailChange, AuditActions.UserEmailChanged)]
    public async Task A_wrong_password_that_waited_doesn_t_stop_a_link_halfway(ActionPurpose purpose, string action)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var signedIn = factory.CreateBrowser();
        await signedIn.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var secret = await IssueAsync(factory.Tenant, user, purpose);

        await WrongPasswordAfterAsync(user, () => UseLinkAsync(factory.Tenant, secret));

        await AssertFinishedAsync(user, action);
    }

    // The invitation confirms the address and sets the password: with a save for each, the second would fail.
    [Fact]
    public async Task A_wrong_password_that_waited_doesn_t_stop_an_invitation_halfway()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var secret = await IssueAsync(factory.Tenant, user, ActionPurpose.Invitation);

        await WrongPasswordAfterAsync(user, () => UseLinkAsync(factory.Tenant, secret));

        await AssertFinishedAsync(user, AuditActions.UserPasswordSet);
        Assert.Contains(await EventsAsync(factory.Tenant, user), e => e.Action == AuditActions.UserEmailVerified);
        Assert.True((await StoredAsync(user)).EmailConfirmed);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, NewPassword);
    }

    // Not confirmed yet, so the wrong password is still counted once the address changed (ADR-0014).
    [Fact]
    public async Task A_wrong_password_that_waited_doesn_t_stop_an_administrator_s_address_change_halfway()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var newEmail = $"{TestData.Unique("other")}@example.test";

        await WrongPasswordAfterAsync(user, () => factory.UseAsync<UserAdminService, bool>(factory.Tenant, async admin =>
            (await admin.UpdateAsync((await admin.FindAsync(user.Id))!, new UserChanges(Email: newEmail), Cancellation)).Succeeded));

        await AssertFinishedAsync(user, AuditActions.UserUpdated);
        Assert.Equal(newEmail, (await StoredAsync(user)).Email);
    }

    [Fact]
    public async Task A_wrong_password_that_waited_doesn_t_stop_an_administrator_s_authenticator_removal_halfway()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var signedIn = factory.CreateBrowser();
        await signedIn.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        await WrongPasswordAfterAsync(user, () => factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
            await services.GetRequiredService<AuthenticatorService>().ResetAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!)));

        await AssertFinishedAsync(user, AuditActions.UserMfaRemoved);
        Assert.False((await StoredAsync(user)).TwoFactorEnabled);
    }

    // The wrong password counts first, on the row the administrator's request read before it.
    [Fact]
    public async Task Disabling_a_user_takes_effect_although_a_wrong_password_was_counted_meanwhile()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var disable = await PrepareAsync(factory.Tenant, user, Change.Disable);

        await factory.QueueOnUserAsync(user.Id, () => browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong), disable);

        var stored = await StoredAsync(user);
        Assert.NotNull(stored.DisabledAt);
        Assert.Equal(1, stored.AccessFailedCount);
        Assert.Single(await EventsAsync(factory.Tenant, user), e => e.Action == AuditActions.UserDisabled);
    }

    // As disabling is: a protection that someone guessing passwords could put off would be a weak one.
    [Fact]
    public async Task Requiring_a_second_factor_takes_effect_although_a_wrong_password_was_counted_meanwhile()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await factory.QueueOnUserAsync(user.Id,
            () => browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong),
            () => factory.RequireMfaOfAsync(factory.Tenant, user.Id));

        var stored = await StoredAsync(user);
        Assert.Equal((true, 1), (stored.MfaRequired, stored.AccessFailedCount));
    }

    [Fact]
    public async Task Two_changes_to_a_user_at_once_are_both_kept()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);

        AdminResult<User>? renamed = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.RequireMfaOfAsync(factory.Tenant, user.Id),
            async () => renamed = await UpdateAsync(user, new UserChanges(Email: user.Email, FirstName: "Grace")));

        Assert.True(renamed!.Succeeded);
        var stored = await StoredAsync(user);
        Assert.Equal(("Grace", true), (stored.FirstName, stored.MfaRequired));
        // Each event says what its own request changed, and nothing of the other's.
        Assert.Equal(["first_name", "mfa_required"], (await EventsAsync(factory.Tenant, user))
            .Where(e => e.Action == AuditActions.UserUpdated).Select(e => AuditService.DataOf(e)["fields"]).Order());
    }

    // The console's form always sends the address it was opened with.
    [Fact]
    public async Task Names_saved_with_an_address_that_has_just_changed_are_refused_and_the_new_address_stays()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var secret = await IssueAsync(factory.Tenant, user, ActionPurpose.EmailChange);
        var newEmail = Assert.Single(await factory.LinksOfAsync(factory.Tenant, user.Id)).NewEmail;

        AdminResult<User>? renamed = null;
        await factory.QueueOnUserAsync(user.Id,
            () => UseLinkAsync(factory.Tenant, secret),
            async () => renamed = await UpdateAsync(user, new UserChanges(Email: user.Email, FirstName: "Grace")));

        Assert.Equal(UserAdminService.Invalid.Code, renamed!.Code);
        var stored = await StoredAsync(user);
        Assert.Equal((newEmail, "Ada"), (stored.Email, stored.FirstName));
    }

    [Fact]
    public async Task Changes_that_waited_while_the_user_was_erased_write_nothing_back()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);

        AdminResult<User>? changed = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.UseAsync<IUserErasureStore, bool>(factory.Tenant, erasure => erasure.EraseAsync(user.Id, TimeProvider.System.GetUtcNow(), Cancellation)),
            async () => changed = await UpdateAsync(user, new UserChanges(FirstName: "Grace", MfaRequired: true)));

        Assert.Equal(UserAdminService.Invalid.Code, changed!.Code);
        var row = await factory.UseAsync<AuthServerDbContext, User>(factory.Tenant, db =>
            db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter]).AsNoTracking().SingleAsync(u => u.Id == user.Id, Cancellation));
        Assert.Equal(("", null, false), (row.FirstName, row.Email, row.MfaRequired));
        Assert.NotNull(row.DeletedAt);
        Assert.DoesNotContain(await EventsAsync(factory.Tenant, user), e => e.Action == AuditActions.UserUpdated);
    }

    [Fact]
    public async Task Disabling_a_user_is_finished_although_its_caller_hung_up_once_it_was_saved()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var signedIn = factory.CreateBrowser();
        await signedIn.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        using var caller = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);

        await factory.HangUpWhileSessionsEndAsync(user.Id,
            () => factory.UseAsync<UserAdminService, bool>(factory.Tenant, async admin =>
            {
                await admin.DisableAsync((await admin.FindAsync(user.Id))!, caller.Token);
                return true;
            }),
            caller.Cancel);

        Assert.NotNull((await StoredAsync(user)).DisabledAt);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var events = await EventsAsync(factory.Tenant, user);
        Assert.Single(events, e => e.Action == AuditActions.UserDisabled);
        Assert.Single(events, e => e.Action == AuditActions.UserSessionsEnded);
    }

    // The change, ready to run: a link is issued before the user's row is held.
    private async Task<Func<Task>> PrepareAsync(TestTenant tenant, User user, Change change)
    {
        switch (change)
        {
            case Change.Disable:
                return () => factory.UseAsync<UserAdminService, bool>(tenant, async admin =>
                {
                    await admin.DisableAsync((await admin.FindAsync(user.Id))!, Cancellation);
                    return true;
                });
            case Change.ResetPassword:
                var secret = await IssueAsync(tenant, user, ActionPurpose.PasswordReset);
                return async () => Assert.True(await UseLinkAsync(tenant, secret));
            case Change.SignOutEverywhere:
                return () => factory.UseAsync<IServiceProvider, int>(tenant, async services =>
                    await services.GetRequiredService<SessionService>().EndAllAsync(
                        (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!, SessionEndCauses.User, Cancellation));
            default:
                throw new ArgumentOutOfRangeException(nameof(change));
        }
    }

    private Task<string> IssueAsync(TestTenant tenant, User user, ActionPurpose purpose) =>
        factory.UseAsync<IServiceProvider, string>(tenant, async services =>
        {
            var tokens = services.GetRequiredService<ActionTokenService>();
            var stored = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!;
            return purpose == ActionPurpose.EmailChange
                ? (await tokens.IssueEmailChangeAsync(stored, $"{TestData.Unique("other")}@example.test", Cancellation)).Value!
                : await tokens.IssueAsync(stored, purpose, cancellationToken: Cancellation);
        });

    private Task<bool> UseLinkAsync(TestTenant tenant, string secret) =>
        factory.UseAsync<ActionTokenService, bool>(tenant, async tokens => (await tokens.UseAsync(secret, NewPassword, Cancellation)).Succeeded);

    private async Task WrongPasswordAfterAsync(User user, Func<Task<bool>> change)
    {
        using var browser = factory.CreateBrowser();
        await factory.QueueOnUserAsync(user.Id,
            async () => Assert.True(await change()),
            () => browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong));
    }

    // The change went all the way, and the wrong password was counted during it.
    private async Task AssertFinishedAsync(User user, string action)
    {
        Assert.Equal(1, (await StoredAsync(user)).AccessFailedCount);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var events = await EventsAsync(factory.Tenant, user);
        Assert.Single(events, e => e.Action == action);
        Assert.Contains(events, e => e.Action == AuditActions.UserSessionsEnded);
    }

    private void AssertSentToSignIn(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!), StringComparison.Ordinal);
    }

    private Task<AdminResult<User>> UpdateAsync(User user, UserChanges changes) =>
        factory.UseAsync<UserAdminService, AdminResult<User>>(factory.Tenant, async users =>
            await users.UpdateAsync((await users.FindAsync(user.Id))!, changes, Cancellation));

    private async Task<User> StoredAsync(User user) => (await factory.StoredUserAsync(factory.Tenant, user.Id))!;

    private Task<int> RemainingCodesAsync(User user) =>
        factory.UseAsync<IServiceProvider, int>(factory.Tenant, async services =>
            await services.GetRequiredService<AuthenticatorService>().RemainingRecoveryCodesAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!));

    private Task<List<AuditEvent>> EventsAsync(TestTenant tenant, User user) => factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
