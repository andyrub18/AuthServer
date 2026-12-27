using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0028: a second factor can be required of one user, in a tenant that leaves it to each. For them it does all that a tenant's
/// requirement does (<see cref="MfaRequirementTests"/>), and nothing for anyone else. Who sets it is
/// <see cref="UserMfaRequirementAdministrationTests"/>'s.
/// </summary>
public sealed class UserMfaRequirementTests(AuthServerFactory factory)
{
    private const string RequiredHere = "Two-step sign-in is required here";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string Account => factory.Tenant.Url("Auth");

    private string TwoStepPage => factory.Tenant.Url("Auth/Account/TwoStep");

    [Fact]
    public async Task The_user_sets_up_an_app_before_any_session_opens_and_another_user_still_enters_with_a_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var other = await factory.CreateUserAsync(factory.Tenant);
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var password = await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        Assert.Equal(factory.Tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(password.Headers.Location!));
        // Neither going on without the second step, nor a code when there's no app, opens anything.
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf((await browser.GetAsync(Account)).Headers.Location!));
        var setupUrl = Oidc.PathOf((await browser.TypeCodeAsync(factory.Tenant, "123456")).Headers.Location!);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/LoginSetup"), setupUrl);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));

        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));
        var setUp = await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        Assert.Equal(10, TwoStep.RecoveryCodesOn(await ReadAsync(setUp)).Count);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(Account)).StatusCode);
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
        using var others = factory.CreateBrowser();
        await others.SignInAsync(factory.Tenant, other.Email!, TestData.Password);
        Assert.Equal(HttpStatusCode.OK, (await others.GetAsync(Account)).StatusCode);
    }

    [Fact]
    public async Task A_user_with_a_passkey_alone_is_asked_for_it_after_their_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        using var thief = factory.CreateBrowser();
        await thief.TypePasswordAsync(factory.Tenant, user.Email!);

        // The password alone sets up no app: their passkey is what they have.
        Assert.Equal(factory.Tenant.Url("Auth/Account/LoginCode"),
            Oidc.PathOf((await thief.GetAsync(factory.Tenant.Url("Auth/Account/LoginSetup"))).Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));

        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        await browser.UsePasskeyAfterPasswordAsync(factory.Tenant, passkey);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(Account)).StatusCode);
    }

    [Fact]
    public async Task Turned_on_it_ends_a_session_from_a_password_alone_and_nobody_else_s()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var other = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        using var others = factory.CreateBrowser();
        await others.SignInAsync(factory.Tenant, other.Email!, TestData.Password);

        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        var response = await browser.GetAsync(Account);

        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var ended = Assert.Single(await EventsAsync(user), e => e.Action == AuditActions.UserSessionsEnded);
        Assert.Equal((AuditActorTypes.System, SessionEndCauses.MfaRequired), (ended.ActorType, AuditService.DataOf(ended)["cause"]));
        Assert.Equal(HttpStatusCode.OK, (await others.GetAsync(Account)).StatusCode);
    }

    [Fact]
    public async Task Turned_on_it_leaves_the_sessions_and_tokens_of_a_sign_in_with_a_second_factor()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var withCode = factory.CreateBrowser();
        await withCode.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        using var withPasskey = factory.CreateBrowser();
        await withPasskey.UsePasskeyAsync(factory.Tenant, passkey);
        var tokens = await TokensAsync(withCode, client);
        var stamp = (await StoredAsync(user)).SecurityStamp;

        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);

        // Several requests: each refreshes the cookie.
        for (var request = 0; request < 3; request++)
        {
            Assert.Equal(HttpStatusCode.OK, (await withCode.GetAsync(Account)).StatusCode);
            Assert.Equal(HttpStatusCode.OK, (await withPasskey.GetAsync(Account)).StatusCode);
        }

        Assert.NotNull((await Oidc.RefreshAsync(withCode.Http, client, tokens.RefreshToken!)).AccessToken);
        Assert.Equal(stamp, (await StoredAsync(user)).SecurityStamp);
        Assert.Equal(2, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task Turned_on_it_refuses_the_codes_and_refresh_tokens_of_a_password_alone()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var tokens = await TokensAsync(browser, client);
        var pkce = Pkce.Create();
        var unredeemed = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", pkce)), client);

        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        var refreshed = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        var redeemed = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "authorization_code"), ("code", unredeemed),
            ("redirect_uri", client.RedirectUri), ("code_verifier", pkce.Verifier));

        foreach (var response in new[] { refreshed, redeemed })
        {
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var answer = await ReadAsync(response);
            Assert.Contains("invalid_grant", answer);
            // By the requirement, not by another check. It doesn't say whose it is.
            Assert.Contains("A second factor is required", answer);
        }
    }

    [Fact]
    public async Task Prompt_none_gets_login_required_once_it_is_on()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));

        Assert.Equal("login_required", Oidc.RedirectParameters(response, client)["error"]);
    }

    [Fact]
    public async Task The_user_can_replace_their_app_but_not_remove_it()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        var page = await browser.Http.GetStringAsync(TwoStepPage, Cancellation);
        var response = await RemoveAppAsync(browser, authenticator.RecoveryCodes[0]);

        Assert.Contains(RequiredHere, page);
        Assert.DoesNotContain("handler=Remove", page);
        Assert.Contains(RequiredHere, await ReadAsync(response));
        Assert.True((await StoredAsync(user)).TwoFactorEnabled);
        // Refused before the code was looked at: a recovery code isn't spent on it.
        Assert.Equal(AuthenticatorService.RecoveryCodeCount, await factory.UseAsync<IServiceProvider, int>(factory.Tenant, async services =>
            await services.GetRequiredService<AuthenticatorService>().RemainingRecoveryCodesAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!)));

        var setup = factory.Tenant.Url("Auth/Account/TwoStepSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setup, Cancellation));
        var replaced = await browser.SubmitFormAsync(setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)),
            ("Password", TestData.Password), ("CurrentCode", authenticator.RecoveryCodes[0]));
        Assert.Equal(10, TwoStep.RecoveryCodesOn(await ReadAsync(replaced)).Count);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(Account)).StatusCode);
        using var later = factory.CreateBrowser();
        await later.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(key, 1));
    }

    [Fact]
    public async Task The_user_can_t_remove_the_only_second_factor_they_have()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var only = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.UsePasskeyAsync(factory.Tenant, passkey);
        var remove = factory.Tenant.Url($"Auth/Account/PasskeyRemove/{only.Id}");

        var response = await browser.PostWithTokenFromAsync(
            factory.Tenant.Url("Auth/Account/PasskeyAdd"), remove, ("Password", TestData.Password));

        Assert.Contains("this passkey is your only second step", await ReadAsync(response));
        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
    }

    // The page's first look found no requirement; the password's check read the user again after it arrived.
    [Fact]
    public async Task An_app_stays_when_the_requirement_arrives_while_its_page_removes_it()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            () => factory.RequireMfaOfAsync(factory.Tenant, user.Id),
            async () => response = await RemoveAppAsync(browser, authenticator.RecoveryCodes[0]));

        Assert.Contains(RequiredHere, await ReadAsync(response!));
        Assert.True((await StoredAsync(user)).TwoFactorEnabled);
        Assert.DoesNotContain(await EventsAsync(user), e => e.Action == AuditActions.UserMfaRemoved);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(TwoStepPage)).StatusCode);
    }

    // The last step alone: the user was read before the requirement arrived, and the row is what decides.
    [Fact]
    public async Task What_the_services_remove_is_decided_while_they_hold_the_user_s_row()
    {
        var withApp = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, withApp.Id);
        var withPasskey = await factory.CreateUserAsync(factory.Tenant);
        await factory.AddPasskeyAsync(factory.Tenant, withPasskey.Id);
        var only = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, withPasskey.Id));

        AuthenticatorRemoval? app = null;
        await factory.QueueOnUserAsync(withApp.Id,
            () => factory.RequireMfaOfAsync(factory.Tenant, withApp.Id),
            () => AsReadBeforeAsync(withApp, async (services, read) =>
                app = await services.GetRequiredService<AuthenticatorService>().RemoveAsync(read, Guid.CreateVersion7())));
        PasskeyRemoval? passkey = null;
        await factory.QueueOnUserAsync(withPasskey.Id,
            () => factory.RequireMfaOfAsync(factory.Tenant, withPasskey.Id),
            () => AsReadBeforeAsync(withPasskey, async (services, read) =>
                passkey = await services.GetRequiredService<PasskeyService>().RemoveAsync(read, only.Id, Guid.CreateVersion7())));

        Assert.Equal(AuthenticatorRemoval.Required, app);
        Assert.True((await StoredAsync(withApp)).TwoFactorEnabled);
        Assert.Equal(PasskeyRemoval.OnlySecondFactor, passkey);
        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, withPasskey.Id));

        Task AsReadBeforeAsync(User user, Func<IServiceProvider, User, Task> act) =>
            factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
            {
                var read = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!;
                Assert.False(read.MfaRequired);
                await act(services, read);
                return true;
            });
    }

    [Fact]
    public async Task Turned_off_it_ends_nothing_and_the_user_may_remove_their_app()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        await factory.RequireMfaOfAsync(factory.Tenant, user.Id, required: false);

        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(Account)).StatusCode);
        var removed = await RemoveAppAsync(browser, authenticator.RecoveryCodes[0]);
        Assert.Equal($"{TwoStepPage}?done=removed", Oidc.PathOf(removed.Headers.Location!));
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task Turned_off_it_exempts_nobody_from_the_tenant_s_requirement()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var before = factory.CreateBrowser();
        await before.SignInAsync(tenant, user.Email!, TestData.Password);
        await factory.RequireMfaAsync(tenant, required: true);
        await factory.RequireMfaOfAsync(tenant, user.Id);
        await factory.RequireMfaOfAsync(tenant, user.Id, required: false);

        var refused = await before.GetAsync(tenant.Url("Auth"));
        using var browser = factory.CreateBrowser();
        var password = await browser.TypePasswordAsync(tenant, user.Email!);

        Assert.StartsWith(tenant.Url("Auth/Account/Login"), Oidc.PathOf(refused.Headers.Location!));
        Assert.Equal(tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(password.Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task A_setup_page_open_since_before_it_was_turned_off_sets_nothing_up()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        var setupUrl = factory.Tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));

        await factory.RequireMfaOfAsync(factory.Tenant, user.Id, required: false);
        var response = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), setupUrl,
            ("SetupKey", setupKey), ("Code", Totp.Code(key)));
        var openedAgain = await browser.GetAsync(setupUrl);

        Assert.Equal(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(openedAgain.Headers.Location!));
        Assert.Contains("This step has expired. Sign in again.", await ReadAsync(response));
        Assert.False((await StoredAsync(user)).TwoFactorEnabled);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task It_outlives_a_reset()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);

        Assert.True(await factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
            await services.GetRequiredService<AuthenticatorService>().ResetAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!)));

        var stored = await StoredAsync(user);
        Assert.Equal((false, true), (stored.TwoFactorEnabled, stored.MfaRequired));
        Assert.Empty(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/LoginSetup"),
            Oidc.PathOf((await browser.GetAsync(factory.Tenant.Url("Auth/Account/LoginCode"))).Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    // Posted by hand, with the page's token: it has no removal form while a second factor is required.
    private Task<HttpResponseMessage> RemoveAppAsync(TestBrowser browser, string code) =>
        browser.PostWithTokenFromAsync(TwoStepPage, $"{TwoStepPage}?handler=Remove", ("Password", TestData.Password), ("Code", code));

    private static async Task<TokenSet> TokensAsync(TestBrowser signedIn, TestClient client)
    {
        var pkce = Pkce.Create();
        var code = Oidc.CodeFrom(await signedIn.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client);
        return await Oidc.RedeemCodeAsync(signedIn.Http, client, code, pkce);
    }

    private async Task<User> StoredAsync(User user) => (await factory.StoredUserAsync(factory.Tenant, user.Id))!;

    private Task<List<AuditEvent>> EventsAsync(User user) => factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
