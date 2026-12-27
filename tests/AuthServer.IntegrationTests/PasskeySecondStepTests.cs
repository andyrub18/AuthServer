using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0026: after the password, a passkey does as well as a code. A user who has one is never offered to set up an authenticator at
/// sign-in, or someone who only knows the password could set up their own. A change that lands while a passkey waits is seen.
/// </summary>
public sealed class PasskeySecondStepTests(AuthServerFactory factory)
{
    private const string RefusedHere = "This passkey can&#x27;t be used here. Try again with a passkey of this account.";
    private const string Expired = "This step has expired. Sign in again.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_passkey_does_as_well_as_a_code_after_the_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        // Both are offered.
        var page = await browser.Http.GetStringAsync(factory.Tenant.Url("Auth/Account/LoginCode"), Cancellation);
        Assert.Contains("name=\"Code\"", page);
        Assert.True(Passkeys.AsksForPasskey(page));

        var response = await browser.UsePasskeyAfterPasswordAsync(factory.Tenant, passkey);

        Assert.Equal(factory.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        var signedIn = Assert.Single(await EventsAsync(factory.Tenant, user), e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal("pwd pop mfa", AuditService.DataOf(signedIn)["amr"]);

        // The code goes on working, and the step was used up.
        using var other = factory.CreateBrowser();
        await other.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        Assert.Contains(Expired, await ReadAsync(await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 2))));
    }

    [Fact]
    public async Task Another_user_s_passkey_is_refused_after_the_password_and_locks_no_one()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var thief = await factory.CreateUserAsync(factory.Tenant);
        var thiefs = await factory.AddPasskeyAsync(factory.Tenant, thief.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        for (var i = 0; i < 6; i++)
            Assert.Contains(RefusedHere, await ReadAsync(await browser.UsePasskeyAfterPasswordAsync(factory.Tenant, thiefs)));

        foreach (var one in new[] { user, thief })
        {
            Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, one.Id));
            var stored = (await factory.StoredUserAsync(factory.Tenant, one.Id))!;
            Assert.Equal((0, null), (stored.AccessFailedCount, stored.LockoutEnd));
        }

        // The password named the user: the events are about them, never about the passkey's owner.
        Assert.Equal(6, (await EventsAsync(factory.Tenant, user)).Count(e => e.Reason == AuditReasons.PasskeyRefused));
        Assert.DoesNotContain(await EventsAsync(factory.Tenant, thief), e => e.Action == AuditActions.UserSignInFailed);
    }

    [Fact]
    public async Task Without_the_password_step_a_passkey_opens_nothing_there()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        var signIn = factory.Tenant.Url("Auth/Account/Login");
        var question = await browser.AskedForPasskeyAsync(signIn);

        var response = await browser.PostWithTokenFromAsync(signIn, factory.Tenant.Url("Auth/Account/LoginCode?handler=Passkey"),
            ("PasskeyAnswer", passkey.Sign(question.Options)), ("PasskeyChallenge", question.Challenge));

        Assert.Contains(Expired, await ReadAsync(response));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task Where_a_second_factor_is_required_a_user_with_a_passkey_is_asked_for_it_and_never_to_set_up_an_app()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        var passkey = await factory.AddPasskeyAsync(tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var password = await browser.TypePasswordAsync(tenant, user.Email!);

        var codePage = tenant.Url("Auth/Account/LoginCode");
        Assert.Equal(codePage, Oidc.PathOf(password.Headers.Location!));
        var page = await browser.Http.GetStringAsync(codePage, Cancellation);
        Assert.Contains("Use your passkey to finish signing in.", page);
        // Shown until the script finds that the browser can do it.
        Assert.Matches("<p [^>]*data-passkey-unsupported>This browser can&#x27;t use passkeys here", page);
        Assert.DoesNotContain("name=\"Code\"", page);
        var setup = await browser.GetAsync(tenant.Url("Auth/Account/LoginSetup"));
        Assert.Equal(codePage, Oidc.PathOf(setup.Headers.Location!));
        // Nor does its form give a key to whoever posts it.
        var posted = await browser.PostWithTokenFromAsync(codePage, tenant.Url("Auth/Account/LoginSetup"), ("SetupKey", "x"), ("Code", "123456"));
        Assert.Equal(codePage, Oidc.PathOf(posted.Headers.Location!));

        var response = await browser.UsePasskeyAfterPasswordAsync(tenant, passkey);

        Assert.Equal(tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);
    }

    [Fact]
    public async Task A_passkey_added_since_the_password_stops_a_setup_at_sign_in()
    {
        // Whoever only has the password opened the setup page first, and holds a right key and code.
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));
        await factory.AddPasskeyAsync(tenant, user.Id);

        var response = await browser.PostWithTokenFromAsync(
            tenant.Url("Auth/Account/LoginCode"), setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        Assert.Equal(tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(response.Headers.Location!));
        // The page looked first; the service decides, holding the user's row.
        var setup = await factory.UseAsync<IServiceProvider, SetupOutcome>(tenant, async services =>
            (await services.GetRequiredService<AuthenticatorService>().EnableAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!,
                key, Totp.Code(key), keptSessionId: null, replace: false)).Outcome);
        Assert.Equal(SetupOutcome.AlreadySetUp, setup);
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task A_passkey_that_waited_after_the_password_while_the_sessions_ended_opens_nothing()
    {
        // The password's step rests on the old security stamp.
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
                await users.UpdateSecurityStampAsync((await users.FindByIdAsync(user.Id.ToString()))!)),
            async () => response = await browser.UsePasskeyAfterPasswordAsync(factory.Tenant, passkey));

        Assert.Contains(Expired, await ReadAsync(response!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        // It wasn't used.
        Assert.Null(Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id)).LastUsedAt);
    }

    [Fact]
    public async Task A_passkey_that_waited_while_its_user_was_disabled_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.DisableAsync(factory.Tenant, user.Id),
            async () => response = await browser.UsePasskeyAsync(factory.Tenant, passkey));

        Assert.Contains(Passkeys.Refused, await ReadAsync(response!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task A_passkey_that_waited_while_it_was_removed_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
                await services.GetRequiredService<AuthenticatorService>().ResetAsync(
                    (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!)),
            async () => response = await browser.UsePasskeyAsync(factory.Tenant, passkey));

        Assert.Contains(Passkeys.Refused, await ReadAsync(response!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    private Task<List<AuditEvent>> EventsAsync(TestTenant tenant, User user) => factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
