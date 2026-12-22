using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0021: a tenant can require a second factor. Step 5's exit test: such a tenant can't be entered without one. Sign-in sets one
/// up for a user who has none; sessions and refresh tokens from before the switch stop working. ID tokens say how the user signed
/// in (<c>amr</c>), and nothing else does.
/// </summary>
public sealed class MfaRequirementTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_user_without_an_authenticator_sets_one_up_at_sign_in_and_then_enters()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var api = await factory.CreateApiScopeAsync(tenant);
        var client = await factory.CreateClientAsync(tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();

        // The app sends the user to sign in; the password leads to the code page, which leads to setting up.
        var authorize = await browser.GetAsync(Oidc.AuthorizeUrl(client, $"openid email offline_access {api}", pkce));
        var login = Oidc.PathOf(authorize.Headers.Location!);
        var returnUrl = QueryHelpers.ParseQuery(new Uri(new Uri("https://localhost"), login).Query)["ReturnUrl"].ToString();
        var password = await browser.SubmitFormAsync(login, ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        var codePage = await browser.GetAsync(Oidc.PathOf(password.Headers.Location!));
        var setupUrl = Oidc.PathOf(codePage.Headers.Location!);
        Assert.StartsWith(tenant.Url("Auth/Account/LoginSetup"), setupUrl);
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));

        var setupPage = await browser.GetAsync(setupUrl);
        var (key, setupKey) = TwoStep.KeyOn(await setupPage.Content.ReadAsStringAsync(Cancellation));
        var setUp = await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        var shown = await setUp.Content.ReadAsStringAsync(Cancellation);
        Assert.Equal(10, TwoStep.RecoveryCodesOn(shown).Count);
        Assert.Contains("Continue", shown);
        Assert.True((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);

        // Continue: back to the app, with a session whose sign-in used a code.
        var code = Oidc.CodeFrom(await browser.GetAsync(returnUrl), client);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        var identityToken = await Oidc.ValidateAsync(browser.Http, tenant, tokens.IdentityToken!, client.ClientId);
        Assert.True(identityToken.TryGetPayloadValue<string[]>("amr", out var methods));
        Assert.Equal(["pwd", "otp", "mfa"], methods);
        var accessToken = await Oidc.ValidateAsync(browser.Http, tenant, tokens.AccessToken, api);
        Assert.DoesNotContain(accessToken.Claims, claim => claim.Type == "amr");
        Assert.False((await UserInfoAsync(browser, tenant, tokens.AccessToken)).TryGetProperty("amr", out _));

        // A refreshed ID token keeps the sign-in's methods.
        var refreshed = await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!);
        Assert.True((await Oidc.ValidateAsync(browser.Http, tenant, refreshed.IdentityToken!, client.ClientId))
            .TryGetPayloadValue<string[]>("amr", out var refreshedMethods));
        Assert.Equal(["pwd", "otp", "mfa"], refreshedMethods);

        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));
        var enabled = Assert.Single(events, e => e.Action == AuditActions.UserMfaEnabled);
        Assert.Equal((AuditActorTypes.User, "false"), (enabled.ActorType, AuditService.DataOf(enabled)["replaced"]));
        Assert.False(factory.Logs.Contains(key));
    }

    [Fact]
    public async Task A_password_only_sign_in_says_so_in_the_ID_token()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();

        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        var identityToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.IdentityToken!, client.ClientId);
        // An array, as OpenID Connect wants, even for one method.
        Assert.True(identityToken.TryGetPayloadValue<JsonElement>("amr", out var methods));
        Assert.Equal(JsonValueKind.Array, methods.ValueKind);
        Assert.Equal(["pwd"], methods.EnumerateArray().Select(method => method.GetString()));
    }

    [Fact]
    public async Task A_key_changed_in_the_form_sets_nothing_up()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, _) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));

        // The field holds the key protected for this user, for 10 minutes: a key in plain text, or someone else's, isn't one.
        var response = await browser.SubmitFormAsync(setupUrl, ("SetupKey", key), ("Code", Totp.Code(key)));

        Assert.Contains("This page expired before the code was confirmed.", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task A_wrong_code_at_setup_sets_nothing_up_and_opens_nothing()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));

        var response = await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.WrongCode(key)));

        var page = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains("That code isn&#x27;t right for this QR code.", page);
        // The same key again, to try once more.
        Assert.Equal(key, TwoStep.KeyOn(page).Key);
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task The_sign_in_setup_page_is_never_cached()
    {
        // Its answers show the new key, then the recovery codes: the codes' answer has no form, so antiforgery sets nothing.
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var setupPage = await browser.GetAsync(setupUrl);
        var (key, setupKey) = TwoStep.KeyOn(await setupPage.Content.ReadAsStringAsync(Cancellation));

        var setUp = await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        Assert.Equal(10, TwoStep.RecoveryCodesOn(await setUp.Content.ReadAsStringAsync(Cancellation)).Count);
        Assert.All(new[] { setupPage, setUp }, response => Assert.True(response.Headers.CacheControl?.NoStore));
    }

    [Fact]
    public async Task A_key_set_up_since_the_password_is_never_replaced_at_sign_in()
    {
        // Someone who has the password keeps a setup page open. The user sets up their own authenticator. That page's key is still
        // protected for the user, for 10 minutes, and a new password step gets past the changed stamp: the key stays the user's.
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        using var other = factory.CreateBrowser();
        await other.TypePasswordAsync(tenant, user.Email!);
        var (otherKey, otherSetupKey) = TwoStep.KeyOn(await other.Http.GetStringAsync(setupUrl, Cancellation));
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, user.Id);
        await other.TypePasswordAsync(tenant, user.Email!);

        var response = await other.PostWithTokenFromAsync(tenant.Url("Auth/Account/Login"), setupUrl,
            ("SetupKey", otherSetupKey), ("Code", Totp.Code(otherKey)));

        Assert.StartsWith(tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
        Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserMfaEnabled);
        using var later = factory.CreateBrowser();
        await later.TypePasswordAsync(tenant, user.Email!);
        Assert.Contains("That code isn&#x27;t right.",
            await (await later.TypeCodeAsync(tenant, Totp.Code(otherKey, 1))).Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(HttpStatusCode.Redirect, (await later.TypeCodeAsync(tenant, Totp.Code(authenticator.Key, 1))).StatusCode);
    }

    [Fact]
    public async Task Setting_up_at_sign_in_ends_the_other_sessions_in_the_user_s_name()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var before = factory.CreateBrowser();
        await before.SignInAsync(tenant, user.Email!, TestData.Password);
        await factory.RequireMfaAsync(tenant, required: true);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));

        await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        // The request had no session yet: the user who proved the key is who acted.
        var ended = Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSessionsEnded);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString(), SessionEndCauses.MfaEnabled),
            (ended.ActorType, ended.ActorId, AuditService.DataOf(ended)["cause"]));
        Assert.Equal(1, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task An_account_locked_since_the_password_sets_nothing_up_at_sign_in()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));
        using var guesser = factory.CreateBrowser();
        for (var attempt = 0; attempt < 5; attempt++)
            await guesser.TypePasswordAsync(tenant, user.Email!, "Not-my-Passw0rd");

        var response = await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        Assert.Contains("Too many failed attempts", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task A_session_opened_before_the_requirement_ends_at_its_next_request()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);

        await factory.RequireMfaAsync(tenant, required: true);
        var response = await browser.GetAsync(tenant.Url("Auth"));

        Assert.StartsWith(tenant.Url("Auth/Account/Login"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
        var ended = Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSessionsEnded);
        Assert.Equal((AuditActorTypes.System, SessionEndCauses.MfaRequired), (ended.ActorType, AuditService.DataOf(ended)["cause"]));
    }

    [Fact]
    public async Task A_session_opened_with_a_code_goes_on_under_the_requirement()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        await factory.RequireMfaAsync(tenant, required: true);

        // Several requests: each refreshes the cookie, which keeps all of the sign-in's methods.
        for (var request = 0; request < 3; request++)
            Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);
    }

    [Fact]
    public async Task A_refresh_token_from_before_the_requirement_is_refused()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        await factory.RequireMfaAsync(tenant, required: true);
        var response = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("invalid_grant", await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task Prompt_none_gets_login_required_once_the_requirement_is_on()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await Oidc.SignInAndGetCodeAsync(browser, client, "openid", Pkce.Create(), user.Email!, TestData.Password);

        await factory.RequireMfaAsync(tenant, required: true);
        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));

        Assert.Equal("login_required", Oidc.RedirectParameters(response, client)["error"]);
    }

    [Fact]
    public async Task Back_to_optional_ends_nothing()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(tenant, user.Email!, Totp.Code(authenticator.Key, 1));

        await factory.RequireMfaAsync(tenant, required: false);

        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);
        Assert.Equal(1, await factory.SessionCountAsync(tenant, user.Id));
    }

    [Fact]
    public async Task Removing_the_authenticator_is_refused_while_the_tenant_requires_one()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(tenant, user.Email!, Totp.Code(authenticator.Key, 1));
        var page = tenant.Url("Auth/Account/TwoStep");

        Assert.DoesNotContain("handler=Remove", await browser.Http.GetStringAsync(page, Cancellation));
        var response = await browser.PostWithTokenFromAsync(page, $"{page}?handler=Remove",
            ("Password", TestData.Password), ("Code", Totp.Code(authenticator.Key, 2)));

        Assert.Contains("Two-step sign-in is required here", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.True((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
    }

    private static async Task<JsonElement> UserInfoAsync(TestBrowser browser, TestTenant tenant, string accessToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, tenant.Url("connect/userinfo"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", accessToken);
        using var response = await browser.Http.SendAsync(request, Cancellation);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return document.RootElement.Clone();
    }
}
