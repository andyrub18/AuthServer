using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0021: the account's two-step sign-in. Setting up, replacing, new recovery codes and removing ask for the password, and a
/// code once there's an authenticator. A change ends the other sessions; this browser stays signed in. So do the other account
/// pages' checks: with an authenticator, the password alone isn't enough.
/// </summary>
public sealed class TwoStepAccountTests(AuthServerFactory factory)
{
    private const string WrongPasswordOrCode = "That isn&#x27;t your current password, or that code isn&#x27;t right.";
    private const string CodeMissing = "Type a code from your authenticator app, or a recovery code, with your password.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string Setup => factory.Tenant.Url("Auth/Account/TwoStepSetup");

    private string TwoStepPage => factory.Tenant.Url("Auth/Account/TwoStep");

    [Fact]
    public async Task The_account_pages_need_a_session()
    {
        using var browser = factory.CreateBrowser();

        foreach (var page in new[] { TwoStepPage, Setup })
            Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf((await browser.GetAsync(page)).Headers.Location!));
    }

    [Fact]
    public async Task Setting_up_an_authenticator_shows_ten_codes_and_signs_out_the_other_browsers()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        using var other = factory.CreateBrowser();
        await other.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(Setup, Cancellation));

        var response = await browser.SubmitFormAsync(Setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)), ("Password", TestData.Password));

        var page = await response.Content.ReadAsStringAsync(Cancellation);
        var codes = TwoStep.RecoveryCodesOn(page);
        Assert.Equal(10, codes.Count);
        Assert.True((await factory.StoredUserAsync(factory.Tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await other.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        Assert.Contains(events, e => e.Action == AuditActions.UserMfaEnabled && e.ActorType == AuditActorTypes.User);
        Assert.Contains(events, e => e.Action == AuditActions.UserSessionsEnded && AuditService.DataOf(e)["cause"] == SessionEndCauses.MfaEnabled);
        Assert.DoesNotContain(codes.Append(key), secret => factory.Logs.Contains(secret));

        // The next sign-in asks for a code.
        using var later = factory.CreateBrowser();
        await later.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(key, 1));
    }

    [Fact]
    public async Task The_pages_that_show_a_key_or_recovery_codes_are_never_cached()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var setupPage = await browser.GetAsync(Setup);
        var (key, setupKey) = TwoStep.KeyOn(await setupPage.Content.ReadAsStringAsync(Cancellation));
        var setUp = await browser.SubmitFormAsync(Setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)), ("Password", TestData.Password));

        var newCodes = await browser.PostWithTokenFromAsync(TwoStepPage, $"{TwoStepPage}?handler=Codes",
            ("Password", TestData.Password), ("Code", Totp.Code(key, 1)));

        Assert.Equal(10, TwoStep.RecoveryCodesOn(await newCodes.Content.ReadAsStringAsync(Cancellation)).Count);
        Assert.All(new[] { setupPage, setUp, newCodes }, response => Assert.True(response.Headers.CacheControl?.NoStore));
    }

    [Fact]
    public async Task Setting_up_asks_for_the_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(Setup, Cancellation));

        var missing = await browser.SubmitFormAsync(Setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)));
        var wrong = await browser.SubmitFormAsync(Setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)), ("Password", "Not-my-Passw0rd"));

        Assert.Contains("Type your current password.", await missing.Content.ReadAsStringAsync(Cancellation));
        Assert.Contains("That isn&#x27;t your current password.", await wrong.Content.ReadAsStringAsync(Cancellation));
        Assert.False((await factory.StoredUserAsync(factory.Tenant, user.Id))!.TwoFactorEnabled);
        var refused = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal("mfa_setup", AuditService.DataOf(refused)["action"]);
    }

    [Fact]
    public async Task A_mistyped_new_code_spends_no_recovery_code()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(Setup, Cancellation));

        var response = await browser.SubmitFormAsync(Setup,
            ("SetupKey", setupKey), ("Code", Totp.WrongCode(key)), ("Password", TestData.Password), ("CurrentCode", authenticator.RecoveryCodes[0]));

        Assert.Contains("That code isn&#x27;t right for this QR code.", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(10, await RemainingCodesAsync(user.Id));
    }

    [Fact]
    public async Task Replacing_the_authenticator_asks_a_code_from_the_old_one_and_then_only_the_new_one_works()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var old = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(old.Key, 1));
        var page = await browser.Http.GetStringAsync(Setup, Cancellation);
        Assert.Contains("name=\"CurrentCode\"", page);
        var (key, setupKey) = TwoStep.KeyOn(page);

        var withoutCode = await browser.SubmitFormAsync(Setup, ("SetupKey", setupKey), ("Code", Totp.Code(key)), ("Password", TestData.Password));
        Assert.Contains(CodeMissing, await withoutCode.Content.ReadAsStringAsync(Cancellation));
        var replaced = await browser.SubmitFormAsync(Setup,
            ("SetupKey", setupKey), ("Code", Totp.Code(key)), ("Password", TestData.Password), ("CurrentCode", Totp.Code(old.Key, 2)));

        var codes = TwoStep.RecoveryCodesOn(await replaced.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(10, codes.Count);
        Assert.Empty(codes.Intersect(old.RecoveryCodes));
        using var later = factory.CreateBrowser();
        await later.TypePasswordAsync(factory.Tenant, user.Email!);
        Assert.Equal(HttpStatusCode.OK, (await later.TypeCodeAsync(factory.Tenant, old.RecoveryCodes[0])).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await later.TypeCodeAsync(factory.Tenant, Totp.Code(key, 1))).StatusCode);
        var enabled = (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)))
            .Where(e => e.Action == AuditActions.UserMfaEnabled).Select(e => AuditService.DataOf(e)["replaced"]).Order();
        Assert.Equal(["false", "true"], enabled);
    }

    [Fact]
    public async Task New_recovery_codes_replace_the_old_ones()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        var response = await browser.PostWithTokenFromAsync(TwoStepPage, $"{TwoStepPage}?handler=Codes",
            ("Password", TestData.Password), ("Code", Totp.Code(authenticator.Key, 2)));

        var codes = TwoStep.RecoveryCodesOn(await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(10, codes.Count);
        Assert.Empty(codes.Intersect(authenticator.RecoveryCodes));
        using var later = factory.CreateBrowser();
        await later.TypePasswordAsync(factory.Tenant, user.Email!);
        Assert.Equal(HttpStatusCode.OK, (await later.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[0])).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await later.TypeCodeAsync(factory.Tenant, codes[0])).StatusCode);
        Assert.Contains(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserRecoveryCodesGenerated && e.ActorType == AuditActorTypes.User);
    }

    [Fact]
    public async Task Removing_the_authenticator_asks_the_password_and_a_code_and_signs_out_the_other_browsers()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        using var other = factory.CreateBrowser();
        await other.TypePasswordAsync(factory.Tenant, user.Email!);
        await other.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[0]);

        var withoutCode = await browser.PostWithTokenFromAsync(TwoStepPage, $"{TwoStepPage}?handler=Remove", ("Password", TestData.Password));
        Assert.Contains(CodeMissing, await withoutCode.Content.ReadAsStringAsync(Cancellation));
        var removed = await browser.PostWithTokenFromAsync(TwoStepPage, $"{TwoStepPage}?handler=Remove",
            ("Password", TestData.Password), ("Code", Totp.Code(authenticator.Key, 2)));

        Assert.Equal($"{TwoStepPage}?done=removed", Oidc.PathOf(removed.Headers.Location!));
        Assert.False((await factory.StoredUserAsync(factory.Tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await other.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        Assert.Contains(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserMfaRemoved && e.ActorType == AuditActorTypes.User);

        // The password alone signs in again.
        using var later = factory.CreateBrowser();
        await Oidc.SignInAndGetCodeAsync(later, client, "openid", Pkce.Create(), user.Email!, TestData.Password);
    }

    [Fact]
    public async Task With_an_authenticator_changing_the_password_asks_a_code_and_gives_one_answer_for_either_mistake()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        var page = factory.Tenant.Url("Auth/Account/ChangePassword");
        Task<HttpResponseMessage> ChangeAsync(string password, string? code) => browser.SubmitFormAsync(page,
            [("Input.CurrentPassword", password), ("Input.NewPassword", "Brand-New-Passw0rd"), ("Input.ConfirmPassword", "Brand-New-Passw0rd"),
                .. code is null ? Array.Empty<(string, string)>() : [("Input.Code", code)]]);

        var missing = await ChangeAsync(TestData.Password, code: null);
        var wrongCode = await ChangeAsync(TestData.Password, Totp.WrongCode(authenticator.Key));
        var wrongPassword = await ChangeAsync("Not-my-Passw0rd", Totp.Code(authenticator.Key, 2));
        Assert.Contains(CodeMissing, await missing.Content.ReadAsStringAsync(Cancellation));
        Assert.Contains(WrongPasswordOrCode, await wrongCode.Content.ReadAsStringAsync(Cancellation));
        Assert.Contains(WrongPasswordOrCode, await wrongPassword.Content.ReadAsStringAsync(Cancellation));

        // A recovery code does too.
        var changed = await ChangeAsync(TestData.Password, authenticator.RecoveryCodes[0]);

        Assert.Equal(HttpStatusCode.Redirect, changed.StatusCode);
        var refusals = (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)))
            .Where(e => e.Action == AuditActions.UserReauthenticationFailed).Select(e => e.Reason).Order();
        // A missing code is refused before anything is checked: no event, nothing counted.
        Assert.Equal([AuditReasons.WrongCode, AuditReasons.WrongPassword], refusals);
    }

    [Fact]
    public async Task With_an_authenticator_changing_the_email_address_asks_a_code()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        var page = factory.Tenant.Url("Auth/Account/ChangeEmail");
        var newEmail = $"{TestData.Unique("moved")}@example.test";

        var missing = await browser.SubmitFormAsync(page, ("Input.NewEmail", newEmail), ("Input.CurrentPassword", TestData.Password));
        var sent = await browser.SubmitFormAsync(page,
            ("Input.NewEmail", newEmail), ("Input.CurrentPassword", TestData.Password), ("Input.Code", Totp.Code(authenticator.Key, 2)));

        Assert.Contains(CodeMissing, await missing.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(HttpStatusCode.OK, sent.StatusCode);
        Assert.NotNull(factory.Emails.LastSentTo(newEmail));
    }

    private Task<int> RemainingCodesAsync(Guid userId) =>
        factory.UseAsync<AuthenticatorService, int>(factory.Tenant, async authenticators =>
            await authenticators.RemainingRecoveryCodesAsync((await factory.StoredUserAsync(factory.Tenant, userId))!));
}
