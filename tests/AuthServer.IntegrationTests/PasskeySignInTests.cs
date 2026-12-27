using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0026: a passkey is a complete sign-in, with nothing typed and no code after it. An answer works once, for this tenant, this
/// server's domain and the page that asked, and every refusal reads the same.
/// </summary>
public sealed class PasskeySignInTests(AuthServerFactory factory)
{
    private const string Wrong = "Not-my-Passw0rd";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string SignInPage => factory.Tenant.Url("Auth/Account/Login");

    [Fact]
    public async Task A_passkey_signs_in_with_nothing_typed_and_counts_as_two_factors()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(tenant);
        var passkey = await factory.AddPasskeyAsync(tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var response = await browser.UsePasskeyAsync(tenant, passkey);

        Assert.Equal(tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);
        var signedIn = Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal("pop mfa", AuditService.DataOf(signedIn)["amr"]);
        Assert.Equal(user.Id.ToString(), signedIn.ActorId);

        // The app gets the user, and how they signed in.
        var pkce = Pkce.Create();
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", pkce)), client);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        var idToken = await Oidc.ValidateAsync(browser.Http, tenant, tokens.IdentityToken!, client.ClientId);
        Assert.Equal(user.Id.ToString(), idToken.Subject);
        Assert.Equal(["pop", "mfa"], idToken.GetPayloadValue<string[]>("amr"));
        Assert.NotNull(Assert.Single(await factory.PasskeysOfAsync(tenant, user.Id)).LastUsedAt);
        Assert.False(factory.Logs.Contains(user.Email!));
    }

    [Fact]
    public async Task The_sign_in_page_asks_for_any_passkey_of_the_domain_and_always_to_unlock_it()
    {
        // Asked the same whatever accounts exist: the page has no address yet.
        using var browser = factory.CreateBrowser();

        var page = await browser.Http.GetStringAsync(SignInPage, Cancellation);

        var options = JsonSerializer.Deserialize<JsonElement>(Passkeys.QuestionOn(page).Options);
        Assert.Equal("localhost", options.GetProperty("rpId").GetString());
        Assert.Equal("required", options.GetProperty("userVerification").GetString());
        Assert.Equal(0, options.GetProperty("allowCredentials").GetArrayLength());
        Assert.Contains("autocomplete=\"username webauthn\"", page);
        // Hidden until the script finds that the browser can do it. The script is a file: nothing inline.
        Assert.Matches("<form [^>]*data-passkey=\"autofill\"[^>]* hidden", page);
        Assert.Single(Regex.Matches(page, "<script"));
        var file = Regex.Match(page, "<script src=\"([^\"]+/js/passkeys\\.js)\" defer></script>").Groups[1].Value;
        // Its URL leads somewhere. (The test host has no static files' contents: a browser checks what it does.)
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(file)).StatusCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Keep_me_signed_in_applies_to_a_passkey(bool rememberMe)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        var response = await browser.UsePasskeyAsync(factory.Tenant, passkey, rememberMe);

        var cookie = Assert.Single(response.Headers.GetValues("Set-Cookie"), c => c.StartsWith(".AuthServer.Session", StringComparison.Ordinal));
        Assert.Equal(rememberMe, cookie.Contains("expires=", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("Auth/Account/ChangePassword", true)]
    [InlineData("https://evil.example/", false)]
    public async Task A_passkey_returns_only_to_a_local_address(string returnUrl, bool local)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        var target = local ? factory.Tenant.Url(returnUrl) : returnUrl;
        var page = await browser.Http.GetStringAsync($"{SignInPage}?ReturnUrl={Uri.EscapeDataString(target)}", Cancellation);
        // The passkey's form carries it.
        var action = WebUtility.HtmlDecode(Regex.Match(page, "action=\"([^\"]*handler=Passkey[^\"]*)\"").Groups[1].Value);
        Assert.Contains(Uri.EscapeDataString(target), action);
        var question = Passkeys.QuestionOn(page);

        var response = await browser.PostWithTokenFromAsync(SignInPage, action,
            ("PasskeyAnswer", passkey.Sign(question.Options)), ("PasskeyChallenge", question.Challenge));

        Assert.Equal(local ? target : factory.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task Another_tenant_s_passkey_is_refused_and_named_nowhere()
    {
        var (home, other) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(home);
        var passkey = await factory.AddPasskeyAsync(home, user.Id);
        using var browser = factory.CreateBrowser();

        await AssertRefusedAsync(await browser.UsePasskeyAsync(other, passkey));

        Assert.Equal(0, await factory.SessionCountAsync(home, user.Id));
        var refused = Assert.Single(await factory.AuditEventsAsync(other, e => e.Action == AuditActions.UserSignInFailed));
        Assert.Equal((AuditReasons.PasskeyRefused, AuditActorTypes.Anonymous, null), (refused.Reason, refused.ActorType, refused.SubjectId));
        Assert.Null(refused.Data);
        Assert.DoesNotContain(await factory.AuditEventsAboutAsync(home, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserSignInFailed);
    }

    /// <summary>What's wrong with an answer whose passkey is the user's own.</summary>
    public enum Spoiled
    {
        OtherOrigin,
        SubdomainOrigin,
        EmbeddedPage,
        OtherDomain,
        NotUnlocked,
        AnotherUser,
        AnotherKey,
        ChangedChallenge,
        NoChallenge,
        NoAnswer,
        NotJson,
        TooLarge,
    }

    public static TheoryData<Spoiled> EverySpoiled => [.. Enum.GetValues<Spoiled>()];

    [Theory]
    [MemberData(nameof(EverySpoiled))]
    public async Task An_answer_that_isn_t_right_is_refused_and_counts_toward_no_lockout(Spoiled spoiled)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var other = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        var question = await browser.AskedForPasskeyAsync(SignInPage);
        var (answer, challenge) = (passkey.Sign(question.Options), question.Challenge);
        switch (spoiled)
        {
            case Spoiled.OtherOrigin:
                passkey.Origin = "https://evil.example";
                break;
            case Spoiled.SubdomainOrigin:
                passkey.Origin = "https://app.localhost";
                break;
            case Spoiled.EmbeddedPage:
                passkey.CrossOrigin = true;
                break;
            case Spoiled.OtherDomain:
                passkey = new SoftPasskey("evil.example") { UserId = user.Id };
                break;
            case Spoiled.NotUnlocked:
                passkey.Flags &= unchecked((byte)~SoftPasskey.Verified);
                break;
            case Spoiled.AnotherUser:
                passkey.UserId = other.Id;
                break;
            case Spoiled.AnotherKey:
                passkey = new SoftPasskey { UserId = user.Id };
                break;
            case Spoiled.ChangedChallenge:
                challenge = (await browser.AskedForPasskeyAsync(SignInPage)).Challenge;
                break;
            case Spoiled.NoChallenge:
                challenge = "";
                break;
        }

        answer = spoiled switch
        {
            Spoiled.NoAnswer => "",
            Spoiled.NotJson => "[1",
            Spoiled.TooLarge => new string(' ', 100_000) + answer,
            _ => passkey.Sign(question.Options),
        };

        await AssertRefusedAsync(await browser.PostPasskeyAsync(factory.Tenant, answer, challenge));

        foreach (var one in new[] { user, other })
            Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, one.Id));
        var stored = await factory.StoredUserAsync(factory.Tenant, user.Id);
        Assert.Equal((0, null, 0), (stored!.AccessFailedCount, stored.LockoutEnd, stored.FailedPasswords));
        Assert.Null(Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id)).LastUsedAt);
    }

    [Fact]
    public async Task An_answer_works_once()
    {
        // Identity's handler takes the same answer twice when the passkey sends no counter, and synced ones don't.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        using var thief = factory.CreateBrowser();
        var question = await browser.AskedForPasskeyAsync(SignInPage);
        var answer = passkey.Sign(question.Options);

        var first = await browser.PostPasskeyAsync(factory.Tenant, answer, question.Challenge);
        var second = await thief.PostPasskeyAsync(factory.Tenant, answer, question.Challenge);

        Assert.Equal(HttpStatusCode.Redirect, first.StatusCode);
        await AssertRefusedAsync(second);
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));

        // A page opened since then asks something new.
        Assert.Equal(HttpStatusCode.Redirect, (await thief.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
    }

    [Fact]
    public async Task An_answer_sent_many_times_at_once_opens_one_session()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var browsers = Enumerable.Range(0, 6).Select(_ => factory.CreateBrowser()).ToList();
        var question = await browsers[0].AskedForPasskeyAsync(SignInPage);
        var answer = passkey.Sign(question.Options);

        var responses = await Task.WhenAll(browsers.Select(browser => browser.PostPasskeyAsync(factory.Tenant, answer, question.Challenge)));

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.Redirect);
        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task An_answer_from_a_server_whose_clock_is_ahead_works_once_too()
    {
        // Its challenge is later than this server's now: the use is saved at the challenge's time, not before it.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var madeAt = DateTimeOffset.UtcNow.AddMinutes(1);

        Task<PasskeyUse> UseAsync() => factory.UseAsync<IServiceProvider, PasskeyUse>(factory.Tenant, async services =>
            await services.GetRequiredService<PasskeyService>().UseAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!, passkey.ToStore(), madeAt));

        Assert.Equal(PasskeyUse.Accepted, await UseAsync());
        Assert.Equal(PasskeyUse.Spent, await UseAsync());
    }

    [Fact]
    public async Task A_security_key_whose_counter_goes_back_is_refused()
    {
        // The sign of a copied key: the counter is saved with each use.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        passkey.Count = 5;
        Assert.Equal(HttpStatusCode.Redirect, (await browser.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
        using var copy = factory.CreateBrowser();
        passkey.Count = 4;

        await AssertRefusedAsync(await copy.UsePasskeyAsync(factory.Tenant, passkey));
    }

    [Fact]
    public async Task A_disabled_user_s_passkey_gets_the_common_answer()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        await factory.DisableAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        await AssertRefusedAsync(await browser.UsePasskeyAsync(factory.Tenant, passkey));

        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        // The administrator who reads the events learns why.
        var refused = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal((AuditReasons.Disabled, AuditActorTypes.Anonymous), (refused.Reason, refused.ActorType));
    }

    [Fact]
    public async Task A_passkey_for_an_unconfirmed_address_sends_a_new_confirmation_link_and_opens_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var moved = $"{TestData.Unique("moved")}@example.test";
        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async admin =>
            (await admin.UpdateAsync((await admin.FindAsync(user.Id))!, new UserChanges(Email: moved), Cancellation)).Succeeded);
        using var browser = factory.CreateBrowser();

        var response = await browser.UsePasskeyAsync(factory.Tenant, passkey);

        var page = await ReadAsync(response);
        Assert.Contains("Confirm your email address before signing in. We&#x27;ve sent you a new link.", page);
        Assert.NotNull(factory.Emails.LastSentTo(moved));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var refused = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal(AuditReasons.EmailUnconfirmed, refused.Reason);
    }

    [Fact]
    public async Task A_passkey_works_while_the_password_is_locked_out_or_blocked_and_resets_neither()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var lockedUntil = DateTimeOffset.UtcNow.AddMinutes(4);
        await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db => db.Users.Where(one => one.Id == user.Id)
            .ExecuteUpdateAsync(set => set
                .SetProperty(one => one.LockoutEnd, lockedUntil)
                .SetProperty(one => one.FailedPasswords, PasswordRules.MaxFailures), Cancellation));
        using var browser = factory.CreateBrowser();

        var response = await browser.UsePasskeyAsync(factory.Tenant, passkey);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var stored = (await factory.StoredUserAsync(factory.Tenant, user.Id))!;
        Assert.True(stored.IsPasswordBlocked);
        Assert.NotNull(stored.LockoutEnd);
    }

    [Fact]
    public async Task Refused_passkeys_spend_the_budget_of_their_IP_address_alone()
    {
        var address = AuthServerFactory.NewAddress();
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, address);
        using var elsewhere = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());

        // A right one first: it counts nothing.
        Assert.Equal(HttpStatusCode.Redirect, (await browser.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
        await AssertRefusedAsync(await browser.UsePasskeyAsync(factory.Tenant, new SoftPasskey { UserId = user.Id }));

        await Limits.AssertLimitedAsync(await browser.UsePasskeyAsync(factory.Tenant, passkey));
        Assert.Equal(HttpStatusCode.Redirect, (await elsewhere.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
    }

    [Fact]
    public async Task A_page_left_open_too_long_or_changed_to_another_use_is_refused()
    {
        // An hour on the sign-in page. The clock is the test's: the shared server's stays the real one.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var clock = new MovedClock();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));
        using var browser = AuthServerFactory.CreateBrowser(server);
        var question = await browser.AskedForPasskeyAsync(SignInPage);
        var answer = passkey.Sign(question.Options);

        clock.Ahead = TimeSpan.FromMinutes(61);
        await AssertRefusedAsync(await browser.PostPasskeyAsync(factory.Tenant, answer, question.Challenge));

        clock.Ahead = TimeSpan.FromMinutes(59);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PostPasskeyAsync(factory.Tenant, answer, question.Challenge)).StatusCode);
    }

    [Fact]
    public async Task A_host_app_s_passkey_options_change_nothing()
    {
        // An app that embeds AuthServer may set Identity's options for its own users: another domain, no unlocking, any origin.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
            services.Configure<IdentityPasskeyOptions>(options =>
            {
                options.ServerDomain = "app.example";
                options.UserVerificationRequirement = "discouraged";
                options.ValidateOrigin = _ => ValueTask.FromResult(true);
            })));
        using var browser = AuthServerFactory.CreateBrowser(server);

        var options = JsonSerializer.Deserialize<JsonElement>((await browser.AskedForPasskeyAsync(SignInPage)).Options);
        Assert.Equal(("localhost", "required"), (options.GetProperty("rpId").GetString(), options.GetProperty("userVerification").GetString()));

        passkey.Origin = "https://evil.example";
        await AssertRefusedAsync(await browser.UsePasskeyAsync(factory.Tenant, passkey));
        passkey.Origin = AuthServerFactory.PublicOrigin;
        passkey.Flags &= unchecked((byte)~SoftPasskey.Verified);
        await AssertRefusedAsync(await browser.UsePasskeyAsync(factory.Tenant, passkey));
        passkey.Flags |= SoftPasskey.Verified;
        Assert.Equal(HttpStatusCode.Redirect, (await browser.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
    }

    [Fact]
    public async Task A_server_on_an_IP_address_has_no_passkeys()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        await using var server = factory.WithWebHostBuilder(builder => builder.UseSetting("AuthServer:PublicOrigin", "https://192.0.2.7"));
        using var browser = AuthServerFactory.CreateBrowser(server);
        using var asking = factory.CreateBrowser();
        var question = await asking.AskedForPasskeyAsync(SignInPage);

        var page = await browser.Http.GetStringAsync(SignInPage, Cancellation);

        Assert.False(Passkeys.AsksForPasskey(page));
        Assert.DoesNotContain("<script", page);
        await AssertRefusedAsync(await browser.PostPasskeyAsync(factory.Tenant, passkey.Sign(question.Options), question.Challenge), asksAgain: false);
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        Assert.DoesNotContain("Account/Passkeys", await browser.Http.GetStringAsync(factory.Tenant.Url("Auth"), Cancellation));
        foreach (var gone in new[] { "Passkeys", "PasskeyAdd", $"PasskeyRemove/{Guid.NewGuid()}" })
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(factory.Tenant.Url($"Auth/Account/{gone}"))).StatusCode);
    }

    [Fact]
    public async Task After_a_refused_passkey_the_password_form_still_signs_in()
    {
        // The refused page's URL names the passkey's handler: the password form has a URL of its own, and the return address stays.
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var target = factory.Tenant.Url("Auth/Account/ChangePassword");
        var refused = await browser.PostWithTokenFromAsync(SignInPage, $"{SignInPage}?returnUrl={Uri.EscapeDataString(target)}&handler=Passkey",
            ("PasskeyAnswer", "{}"), ("PasskeyChallenge", "x"), ("RememberMe", "true"));

        var page = await ReadAsync(refused);
        Assert.Contains(Passkeys.Refused, page);
        // Nothing about the empty password form, and the box the person ticked stays ticked.
        Assert.DoesNotContain(">Fill in this field", page);
        Assert.Matches("<input[^>]*checked=\"checked\"[^>]*data-passkey-remember|<input[^>]*data-passkey-remember[^>]*checked=\"checked\"", page);
        var forms = Regex.Matches(page, "<form [^>]*action=\"([^\"]+)\"").Select(form => WebUtility.HtmlDecode(form.Groups[1].Value));
        var password = Assert.Single(forms, action => action.StartsWith(SignInPage, StringComparison.Ordinal) && !action.Contains("handler", StringComparison.Ordinal));

        var response = await browser.PostWithTokenFromAsync(SignInPage, password,
            ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        Assert.Equal(target, Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task A_passkey_doesn_t_make_the_password_ask_for_more()
    {
        // Passkeys have no recovery codes: losing the only one mustn't lock the user out (ADR-0026).
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        Assert.Equal(1, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.False((await factory.StoredUserAsync(factory.Tenant, user.Id))!.TwoFactorEnabled);
        using var other = factory.CreateBrowser();
        await Limits.AssertRefusedPasswordAsync(await other.TypePasswordAsync(factory.Tenant, user.Email!, Wrong));
    }

    private static async Task AssertRefusedAsync(HttpResponseMessage response, bool asksAgain = true)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = await ReadAsync(response);
        Assert.Contains(Passkeys.Refused, page);
        // With a new challenge, so the next try can work.
        Assert.Equal(asksAgain, Passkeys.AsksForPasskey(page));
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
