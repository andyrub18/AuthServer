using System.Net;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0021: after the right password, a user with an authenticator app types a code from it, or a recovery code, before any
/// session opens. The step between lives in a cookie of AuthServer's own, for this tenant, this stamp and 5 minutes.
/// </summary>
public sealed class TwoStepSignInTests(AuthServerFactory factory)
{
    private const string WrongCode = "That code isn&#x27;t right.";
    private const string LockedOut = "Too many failed attempts";
    private const string CodesBlocked = "Too many wrong codes from your authenticator app";
    private const string Expired = "This step has expired. Sign in again.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_right_password_opens_no_session_for_a_user_with_an_authenticator()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var response = await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        Assert.Equal(factory.Tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));

        // The step's cookie opens no account page, console or authorization.
        var account = await browser.GetAsync(factory.Tenant.Url("Auth"));
        Assert.Equal(HttpStatusCode.Redirect, account.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(account.Headers.Location!));
        var client = await factory.CreateClientAsync(factory.Tenant, Core.Clients.ClientType.Public);
        var authorize = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create()));
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(authorize.Headers.Location!));
        var noneAsked = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));
        Assert.Equal("login_required", Oidc.RedirectParameters(noneAsked, client)["error"]);
    }

    [Fact]
    public async Task A_code_from_the_authenticator_opens_the_session()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        var response = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Equal(factory.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        var signedIn = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal("pwd otp mfa", AuditService.DataOf(signedIn)["amr"]);
    }

    [Fact]
    public async Task The_code_page_returns_only_to_a_local_address()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var password = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login?ReturnUrl=https%3A%2F%2Fevil.example%2F"),
            ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(factory.Tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(password.Headers.Location!));
        var code = factory.Tenant.Url("Auth/Account/LoginCode?ReturnUrl=https%3A%2F%2Fevil.example%2F");
        var response = await browser.SubmitFormAsync(code, ("Code", Totp.Code(authenticator.Key, 1)));

        Assert.Equal(factory.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task A_wrong_code_and_a_reused_code_get_the_same_answer()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        var wrong = await browser.TypeCodeAsync(factory.Tenant, Totp.WrongCode(authenticator.Key));
        // Step 0's code was accepted at setup: still within the window, and refused as spent.
        var reused = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key));
        var notACode = await browser.TypeCodeAsync(factory.Tenant, "12345");

        foreach (var response in new[] { wrong, reused, notACode })
        {
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.Contains(WrongCode, await response.Content.ReadAsStringAsync(Cancellation));
        }

        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Equal(
            [AuditReasons.WrongCode, AuditReasons.WrongCode, AuditReasons.WrongCode],
            (await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)))
                .Where(e => e.Action == AuditActions.UserSignInFailed).Select(e => e.Reason));
    }

    [Fact]
    public async Task A_code_accepted_at_sign_in_is_refused_a_second_time()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var code = Totp.Code(authenticator.Key, 1);
        using var first = factory.CreateBrowser();
        await first.SignInWithCodeAsync(factory.Tenant, user.Email!, code);
        using var second = factory.CreateBrowser();

        await second.TypePasswordAsync(factory.Tenant, user.Email!);
        var response = await second.TypeCodeAsync(factory.Tenant, code);

        Assert.Contains(WrongCode, await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task A_code_accepted_before_a_later_one_stays_refused()
    {
        // Identity accepts the codes of five steps at a time: each code accepted stays refused, not only the last one.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var (first, second) = (Totp.Code(authenticator.Key, 1), Totp.Code(authenticator.Key, 2));
        using var one = factory.CreateBrowser();
        await one.SignInWithCodeAsync(factory.Tenant, user.Email!, first);
        using var two = factory.CreateBrowser();
        await two.SignInWithCodeAsync(factory.Tenant, user.Email!, second);
        using var three = factory.CreateBrowser();
        await three.TypePasswordAsync(factory.Tenant, user.Email!);

        var again = await three.TypeCodeAsync(factory.Tenant, first);

        Assert.Contains(WrongCode, await again.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(2, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task Wrong_codes_sent_at_once_each_count_toward_the_lockout()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var browsers = Enumerable.Range(0, 10).Select(_ => factory.CreateBrowser()).ToList();
        foreach (var browser in browsers)
            await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        // Checked one at a time: five lock the account, and the five after them find it locked.
        var responses = await Task.WhenAll(browsers.Select(browser => browser.TypeCodeAsync(factory.Tenant, Totp.WrongCode(authenticator.Key))));

        Assert.All(responses, response => Assert.Equal(HttpStatusCode.OK, response.StatusCode));
        Assert.True((await factory.StoredUserAsync(factory.Tenant, user.Id))!.LockoutEnd > TimeProvider.System.GetUtcNow());
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        var failures = events.Where(e => e.Action == AuditActions.UserSignInFailed).ToList();
        Assert.Equal(5, failures.Count(e => e.Reason == AuditReasons.WrongCode));
        Assert.Equal(5, failures.Count(e => e.Reason == AuditReasons.LockedOut));
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task Wrong_codes_of_both_kinds_lock_the_account_and_then_the_right_code_is_refused_too()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        for (var attempt = 0; attempt < 2; attempt++)
            await browser.TypeCodeAsync(factory.Tenant, Totp.WrongCode(authenticator.Key));
        for (var attempt = 0; attempt < 2; attempt++)
            await browser.TypeCodeAsync(factory.Tenant, "AAAAA-BBBBB");
        var fifth = await browser.TypeCodeAsync(factory.Tenant, Totp.WrongCode(authenticator.Key));
        var right = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Contains(LockedOut, await fifth.Content.ReadAsStringAsync(Cancellation));
        Assert.Contains(LockedOut, await right.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        var locked = Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        Assert.Equal(AuditActorTypes.Anonymous, locked.ActorType);
        Assert.Contains(events, e => e.Action == AuditActions.UserSignInFailed && e.Reason == AuditReasons.LockedOut);
    }

    [Fact]
    public async Task A_recovery_code_signs_in_once()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        // Typed as people do: lower case, without the hyphen.
        var typed = authenticator.RecoveryCodes[0].Replace("-", " ", StringComparison.Ordinal).ToLowerInvariant();
        using var first = factory.CreateBrowser();
        using var second = factory.CreateBrowser();

        await first.TypePasswordAsync(factory.Tenant, user.Email!);
        var accepted = await first.TypeCodeAsync(factory.Tenant, typed);
        await second.TypePasswordAsync(factory.Tenant, user.Email!);
        var again = await second.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[0]);

        Assert.Equal(HttpStatusCode.Redirect, accepted.StatusCode);
        Assert.Contains(WrongCode, await again.Content.ReadAsStringAsync(Cancellation));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        Assert.Equal("pwd mfa", AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.UserSignedIn))["amr"]);
        var used = Assert.Single(events, e => e.Action == AuditActions.UserRecoveryCodeUsed);
        Assert.Equal((AuditActorTypes.User, "9"), (used.ActorType, AuditService.DataOf(used)["remaining"]));
    }

    [Fact]
    public async Task A_recovery_code_sent_twice_at_once_works_once()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var browsers = Enumerable.Range(0, 4).Select(_ => factory.CreateBrowser()).ToList();
        foreach (var browser in browsers)
            await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        var responses = await Task.WhenAll(browsers.Select(browser => browser.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[3])));

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.Redirect);
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Equal(9, await factory.UseAsync<AuthenticatorService, int>(factory.Tenant, async authenticators =>
            await authenticators.RemainingRecoveryCodesAsync((await factory.StoredUserAsync(factory.Tenant, user.Id))!)));
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task Past_100_wrong_codes_only_a_recovery_code_works()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        await SetWrongCodesAsync(user.Id, AuthenticatorService.MaxWrongCodes);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        var blocked = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));
        var recovered = await browser.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[1]);

        Assert.Contains(CodesBlocked, await blocked.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(HttpStatusCode.Redirect, recovered.StatusCode);
        Assert.Contains(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSignInFailed && e.Reason == AuditReasons.CodesBlocked);

        // The recovery code reset the count: the authenticator works again.
        using var later = factory.CreateBrowser();
        await later.SignInWithCodeAsync(factory.Tenant, user.Email!, Totp.Code(authenticator.Key, 2));
    }

    [Fact]
    public async Task The_step_is_refused_in_another_tenant()
    {
        var other = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        // A browser sends it only under its tenant's path; copied under another's, it's refused there.
        var cookie = browser.Cookies.GetCookies(new Uri($"https://localhost{factory.Tenant.Url("Auth")}"))[".AuthServer.TwoFactor"];
        Assert.NotNull(cookie);
        Assert.Equal($"/t/{factory.Tenant.Slug}", cookie.Path);
        browser.Cookies.Add(new Uri("https://localhost/"), new Cookie(cookie.Name, cookie.Value, $"/t/{other.Slug}", "localhost"));

        var page = await browser.GetAsync(other.Url("Auth/Account/LoginCode"));
        var posted = await browser.TypeCodeAsync(other, Totp.Code(authenticator.Key, 1));

        Assert.StartsWith(other.Url("Auth/Account/Login"), Oidc.PathOf(page.Headers.Location!));
        Assert.Contains(Expired, await posted.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task The_step_ends_when_the_password_changes()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
            await users.ChangePasswordAsync((await users.FindByIdAsync(user.Id.ToString()))!, TestData.Password, "Another-Passw0rd"));
        var response = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Contains(Expired, await response.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task The_step_lasts_five_minutes_and_never_persists()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        // "Keep me signed in" too: the step's cookie still ends with the browser.
        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"),
            ("Input.Email", user.Email!), ("Input.Password", TestData.Password), ("Input.RememberMe", "true"));

        var setCookie = Assert.Single(response.Headers.GetValues("Set-Cookie"), value => value.StartsWith(".AuthServer.TwoFactor=", StringComparison.Ordinal));
        Assert.DoesNotContain("expires=", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", setCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=lax", setCookie, StringComparison.OrdinalIgnoreCase);

        var options = factory.Services.GetRequiredService<IOptionsMonitor<CookieAuthenticationOptions>>().Get(AuthServerDefaults.TwoFactorScheme);
        var value = setCookie[(setCookie.IndexOf('=') + 1)..setCookie.IndexOf(';')];
        var ticket = options.TicketDataFormat.Unprotect(Uri.UnescapeDataString(value));
        Assert.NotNull(ticket);
        Assert.Equal(TimeSpan.FromMinutes(5), ticket.Properties.ExpiresUtc - ticket.Properties.IssuedUtc);
        Assert.False(ticket.Properties.IsPersistent);
        Assert.False(options.SlidingExpiration);
    }

    [Fact]
    public async Task Signing_out_drops_the_step()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));
        var response = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Contains(Expired, await response.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task Identity_s_passkey_methods_are_refused()
    {
        // Passkeys come with their own ADR. Identity's sign-in with one skips the second step, and its methods keep their state in
        // Identity's two-factor scheme, a host app's.
        Func<AuthServerSignInManager, Task>[] calls =
        [
            signIn => signIn.PasskeySignInAsync("{}"),
            signIn => signIn.MakePasskeyRequestOptionsAsync(null),
            signIn => signIn.MakePasskeyCreationOptionsAsync(new PasskeyUserEntity { Id = "1", Name = "user", DisplayName = "User" }),
            signIn => signIn.PerformPasskeyAttestationAsync("{}"),
            signIn => signIn.PerformPasskeyAssertionAsync("{}"),
        ];

        foreach (var call in calls)
        {
            var refused = await factory.UseAsync<AuthServerSignInManager, Exception?>(factory.Tenant, signIn => Record.ExceptionAsync(() => call(signIn)).AsTask());
            Assert.IsType<NotSupportedException>(refused);
        }
    }

    [Fact]
    public async Task A_host_app_s_own_two_factor_cookie_stays_untouched()
    {
        // The test server registers Identity's two-factor scheme, as an app that uses Identity's sign-in does: AuthServer never
        // signs into it.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var password = await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        var code = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Equal(HttpStatusCode.Redirect, code.StatusCode);
        var cookies = password.Headers.GetValues("Set-Cookie").Concat(code.Headers.GetValues("Set-Cookie")).ToList();
        Assert.DoesNotContain(cookies, value => value.Contains("Identity.", StringComparison.Ordinal));
        Assert.Contains(cookies, value => value.StartsWith(".AuthServer.TwoFactor=", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Nothing_secret_reaches_the_logs_or_the_user_tokens_in_plain_text()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var code = Totp.Code(authenticator.Key, 1);
        using var browser = factory.CreateBrowser();
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);
        await browser.TypeCodeAsync(factory.Tenant, authenticator.RecoveryCodes[2]);

        var tokens = await factory.UseAsync<AuthServerDbContext, List<UserToken>>(factory.Tenant, db =>
            db.UserTokens.AsNoTracking().Where(t => t.UserId == user.Id).ToListAsync(Cancellation));

        // Identity's names for the key and the codes, AuthServer's own for the counters.
        Assert.Equal(
            [("[AspNetUserStore]", "AuthenticatorKey"), ("[AspNetUserStore]", "RecoveryCodes"), ("[AuthServer]", "AuthenticatorState")],
            tokens.Select(t => (t.LoginProvider, t.Name)).Order());
        var secrets = authenticator.RecoveryCodes.Select(c => c.Replace("-", "", StringComparison.Ordinal))
            .Concat(authenticator.RecoveryCodes).Append(authenticator.Key).Append(Totp.Code(authenticator.Key)).ToList();
        foreach (var token in tokens)
            Assert.DoesNotContain(secrets, secret => token.Value!.Contains(secret, StringComparison.OrdinalIgnoreCase));
        foreach (var secret in secrets.Append(code).Append(user.Email!))
            Assert.False(factory.Logs.Contains(secret), "A secret reached the logs.");
    }

    // The count of wrong authenticator codes, as AuthServer stores it next to the key: protected, so through the store.
    private async Task SetWrongCodesAsync(Guid userId, int count)
    {
        var json = $$"""{"Accepted":[],"WrongCodes":{{count}}}""";
        var result = await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
            await users.SetAuthenticationTokenAsync((await users.FindByIdAsync(userId.ToString()))!, "[AuthServer]", "AuthenticatorState", json));
        Assert.True(result.Succeeded);
    }
}
