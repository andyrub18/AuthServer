using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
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
/// ADR-0026: the account's passkeys. Adding and removing ask for the password, and a code when there's an authenticator; an email tells
/// the user about a new one; removing one ends the other sessions; a new password keeps them all, and says so.
/// </summary>
public sealed class PasskeyAccountTests(AuthServerFactory factory)
{
    private const string NotAdded = "The passkey couldn&#x27;t be added. Type your password to try again.";
    private const string NewPassword = "another phrase entirely";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string List => factory.Tenant.Url("Auth/Account/Passkeys");

    private string Add => factory.Tenant.Url("Auth/Account/PasskeyAdd");

    private string Remove(Guid passkeyId) => factory.Tenant.Url($"Auth/Account/PasskeyRemove/{passkeyId}");

    [Fact]
    public async Task The_pages_need_a_session()
    {
        using var browser = factory.CreateBrowser();

        foreach (var page in new[] { List, Add, Remove(Guid.NewGuid()) })
            Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf((await browser.GetAsync(page)).Headers.Location!));
    }

    [Fact]
    public async Task A_user_adds_a_passkey_under_a_name_and_signs_in_with_it()
    {
        var (user, browser) = await SignedInAsync();
        using var _ = browser;
        Assert.Contains(List, await browser.Http.GetStringAsync(factory.Tenant.Url("Auth"), Cancellation));
        Assert.Contains("You have no passkey yet.", await browser.Http.GetStringAsync(List, Cancellation));
        var passkey = new SoftPasskey();
        var name = TestData.Unique("Laptop");

        var question = await TypePasswordAsync(browser);
        var response = await PostPasskeyAsync(browser, passkey.Create(question.Options), question.Challenge, $"  {name} ");

        Assert.Equal($"{List}?done=added", Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(user.Id, passkey.UserId);
        var list = await browser.Http.GetStringAsync($"{List}?done=added", Cancellation);
        Assert.Contains($"<td>{name}</td>", list);
        Assert.Contains("<td>Never</td>", list);

        // The event has the passkey's id, never its name. The email has neither, nor a link.
        var stored = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        var added = Assert.Single(await EventsAsync(user), e => e.Action == AuditActions.UserPasskeyAdded);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (added.ActorType, added.ActorId));
        Assert.Equal(new Dictionary<string, string> { ["passkey_id"] = stored.Id.ToString(), ["notice"] = "sent" }, AuditService.DataOf(added));
        var email = Assert.Single(factory.Emails.SentTo(user.Email!));
        Assert.Equal("A passkey was added to your account", email.Subject);
        Assert.All(new[] { email.TextBody, email.HtmlBody }, body =>
        {
            Assert.DoesNotContain(name, body);
            Assert.DoesNotContain(user.FirstName, body);
            Assert.DoesNotContain("http", body, StringComparison.OrdinalIgnoreCase);
        });
        Assert.False(factory.Logs.Contains(name));
        Assert.False(factory.Logs.Contains(user.Email!));

        // This session goes on, and the passkey opens another.
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(List)).StatusCode);
        using var other = factory.CreateBrowser();
        Assert.Equal(HttpStatusCode.Redirect, (await other.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
        Assert.DoesNotContain("<td>Never</td>", await browser.Http.GetStringAsync(List, Cancellation));
    }

    [Fact]
    public async Task Adding_asks_for_the_password_first()
    {
        var (user, browser) = await SignedInAsync();
        using var _ = browser;

        var opened = await browser.Http.GetStringAsync(Add, Cancellation);
        var missing = await ReadAsync(await browser.SubmitFormAsync(Add));
        var wrong = await ReadAsync(await browser.SubmitFormAsync(Add, ("Password", "Not-my-Passw0rd")));

        Assert.Contains("Type your current password.", missing);
        Assert.Contains("That isn&#x27;t your current password.", wrong);
        // Only the right password gives what the second step needs.
        Assert.All(new[] { opened, missing, wrong }, page => Assert.False(Passkeys.AsksForPasskey(page)));
        var refused = Assert.Single(await EventsAsync(user), e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal("passkey_add", AuditService.DataOf(refused)["action"]);
    }

    [Fact]
    public async Task With_an_authenticator_adding_and_removing_ask_for_a_code_too()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var passkey = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, authenticator.RecoveryCodes[0]);
        const string codeMissing = "Type a code from your authenticator app, or a recovery code, with your password.";

        Assert.Contains(codeMissing, await ReadAsync(await browser.SubmitFormAsync(Add, ("Password", TestData.Password))));
        Assert.Contains(codeMissing, await ReadAsync(await browser.SubmitFormAsync(Remove(passkey.Id), ("Password", TestData.Password))));
        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));

        var adding = await ReadAsync(await browser.SubmitFormAsync(Add, ("Password", TestData.Password), ("Code", authenticator.RecoveryCodes[1])));
        Assert.True(Passkeys.AsksForPasskey(adding));
        var removed = await browser.SubmitFormAsync(Remove(passkey.Id), ("Password", TestData.Password), ("Code", authenticator.RecoveryCodes[2]));
        Assert.Equal($"{List}?done=removed", Oidc.PathOf(removed.Headers.Location!));
    }

    [Fact]
    public async Task The_browser_is_asked_for_a_passkey_that_needs_no_address_and_is_always_unlocked()
    {
        var (user, browser) = await SignedInAsync();
        using var _ = browser;
        var existing = await factory.AddPasskeyAsync(factory.Tenant, user.Id);

        var options = JsonSerializer.Deserialize<JsonElement>((await TypePasswordAsync(browser)).Options);

        Assert.Equal("localhost", options.GetProperty("rp").GetProperty("id").GetString());
        // The tenant's name tells apart one person's accounts in two tenants of this server.
        Assert.Equal($"{user.Email} (Test tenant)", options.GetProperty("user").GetProperty("name").GetString());
        var selection = options.GetProperty("authenticatorSelection");
        Assert.Equal(("required", "required"), (selection.GetProperty("residentKey").GetString(), selection.GetProperty("userVerification").GetString()));
        Assert.Equal("none", options.GetProperty("attestation").GetString());
        // The browser refuses a device that has one already.
        var excluded = Assert.Single(options.GetProperty("excludeCredentials").EnumerateArray());
        Assert.Equal(System.Buffers.Text.Base64Url.EncodeToString(existing.Id), excluded.GetProperty("id").GetString());
    }

    /// <summary>What's wrong with a new passkey, or with the form that sends it.</summary>
    public enum Spoiled
    {
        NotUnlocked,
        OtherOrigin,
        EmbeddedPage,
        NoName,
        LongName,
        AnotherUserSChallenge,
        SignInChallenge,
        NoChallenge,
        ZeroInTransport,
        LongTransport,
        ManyTransports,
        LongId,
    }

    public static TheoryData<Spoiled> EverySpoiled => [.. Enum.GetValues<Spoiled>()];

    [Theory]
    [MemberData(nameof(EverySpoiled))]
    public async Task A_passkey_that_isn_t_right_is_not_added_and_the_password_is_asked_again(Spoiled spoiled)
    {
        var (user, browser) = await SignedInAsync();
        using var _ = browser;
        var passkey = spoiled is Spoiled.LongId ? new SoftPasskey { Id = RandomNumberGenerator.GetBytes(3000) } : new SoftPasskey();
        var (name, question) = ("Laptop", await TypePasswordAsync(browser));
        switch (spoiled)
        {
            case Spoiled.NotUnlocked:
                passkey.Flags &= unchecked((byte)~SoftPasskey.Verified);
                break;
            case Spoiled.OtherOrigin:
                passkey.Origin = "https://evil.example";
                break;
            case Spoiled.EmbeddedPage:
                passkey.CrossOrigin = true;
                break;
            case Spoiled.NoName:
                name = "  ";
                break;
            case Spoiled.LongName:
                name = new string('a', 61);
                break;
            case Spoiled.AnotherUserSChallenge:
                var (__, others) = await SignedInAsync();
                using (others)
                    question = await TypePasswordAsync(others);
                break;
            case Spoiled.SignInChallenge:
                using (var visitor = factory.CreateBrowser())
                    question = question with { Challenge = (await visitor.AskedForPasskeyAsync(factory.Tenant.Url("Auth/Account/Login"))).Challenge };
                break;
            case Spoiled.NoChallenge:
                question = question with { Challenge = "" };
                break;
            // No browser sends these. PostgreSQL's text can't hold the first one.
            case Spoiled.ZeroInTransport:
                passkey.Transports = ["internal\0"];
                break;
            case Spoiled.LongTransport:
                passkey.Transports = [new string('a', 100_000)];
                break;
            case Spoiled.ManyTransports:
                passkey.Transports = [.. Enumerable.Repeat("internal", 10_000)];
                break;
        }

        var response = await PostPasskeyAsync(browser, passkey.Create(question.Options), question.Challenge, name);

        var page = await ReadAsync(response);
        Assert.Contains(NotAdded, page);
        // No new challenge without the password, or one would do forever.
        Assert.False(Passkeys.AsksForPasskey(page));
        Assert.Contains("name=\"Password\"", page);
        Assert.Empty(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        Assert.Empty(factory.Emails.SentTo(user.Email!));
    }

    [Fact]
    public async Task Ten_minutes_after_the_password_it_is_asked_again()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var clock = new MovedClock();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var (passkey, question) = (new SoftPasskey(), await TypePasswordAsync(browser));

        clock.Ahead = TimeSpan.FromMinutes(11);
        Assert.Contains(NotAdded, await ReadAsync(await PostPasskeyAsync(browser, passkey.Create(question.Options), question.Challenge)));

        clock.Ahead = TimeSpan.FromMinutes(9);
        Assert.Equal(HttpStatusCode.Redirect, (await PostPasskeyAsync(browser, passkey.Create(question.Options), question.Challenge)).StatusCode);
    }

    [Fact]
    public async Task A_page_open_since_before_a_new_password_adds_nothing()
    {
        // Someone who knew the old password left the page open, with a passkey of their own: it outlives the password, the page doesn't.
        var (user, browser) = await SignedInAsync();
        using var _ = browser;
        var question = await TypePasswordAsync(browser);
        var first = new SoftPasskey();
        await PostPasskeyAsync(browser, first.Create(question.Options), question.Challenge);

        await SetPasswordByLinkAsync(user);
        await browser.UsePasskeyAsync(factory.Tenant, first);
        var second = await PostPasskeyAsync(browser, new SoftPasskey().Create(question.Options), question.Challenge);

        Assert.Contains(NotAdded, await ReadAsync(second));
        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task A_removed_passkey_doesn_t_come_back_with_the_answer_that_added_it()
    {
        var (user, browser) = await SignedInAsync();
        using var _ = browser;
        var question = await TypePasswordAsync(browser);
        var answer = new SoftPasskey().Create(question.Options);
        await PostPasskeyAsync(browser, answer, question.Challenge);
        var stored = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));

        await browser.SubmitFormAsync(Remove(stored.Id), ("Password", TestData.Password));
        var again = await PostPasskeyAsync(browser, answer, question.Challenge);

        Assert.Contains(NotAdded, await ReadAsync(again));
        Assert.Empty(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
    }

    [Fact]
    public async Task One_passkey_sent_for_two_users_at_once_belongs_to_one_of_them()
    {
        var users = new[] { await factory.CreateUserAsync(factory.Tenant), await factory.CreateUserAsync(factory.Tenant) };

        // Each request holds its own user's row, so nothing but the database's unique key keeps the two apart.
        for (var i = 0; i < 10; i++)
        {
            var passkey = new SoftPasskey();
            using var together = new Barrier(users.Length);
            var added = await Task.WhenAll(users.Select(user => Task.Run(() => factory.UseAsync<IServiceProvider, PasskeyAddition>(factory.Tenant, async services =>
            {
                var stored = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!;
                together.SignalAndWait(TimeSpan.FromSeconds(5), Cancellation);
                return await services.GetRequiredService<PasskeyService>().AddAsync(stored, passkey.ToStore(), "Key");
            }))));

            Assert.Equal([PasskeyAddition.Added, PasskeyAddition.AlreadyAdded], added.Order());
        }
    }

    [Fact]
    public async Task The_same_passkey_is_added_once_and_a_user_can_have_twenty()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        for (var i = 0; i < 18; i++)
            await factory.AddPasskeyAsync(factory.Tenant, user.Id, $"Key {i}");
        var twice = new SoftPasskey { UserId = user.Id };

        Task<PasskeyAddition> AddAsync(SoftPasskey passkey) => factory.UseAsync<IServiceProvider, PasskeyAddition>(factory.Tenant, async services =>
            await services.GetRequiredService<PasskeyService>().AddAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!, passkey.ToStore(), "Key"));

        Assert.Equal([PasskeyAddition.Added, PasskeyAddition.AlreadyAdded], (await Task.WhenAll(AddAsync(twice), AddAsync(twice))).Order());
        // One place left, and three at once.
        var last = await Task.WhenAll(Enumerable.Range(0, 3).Select(_ => AddAsync(new SoftPasskey { UserId = user.Id })));
        Assert.Equal([PasskeyAddition.Added, PasskeyAddition.TooMany, PasskeyAddition.TooMany], last.Order());
        Assert.Equal(20, (await factory.PasskeysOfAsync(factory.Tenant, user.Id)).Count);

        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        Assert.Contains("You have 20 passkeys, the most an account can have.", await browser.Http.GetStringAsync(List, Cancellation));
        Assert.Equal(List, Oidc.PathOf((await browser.GetAsync(Add)).Headers.Location!));
    }

    [Fact]
    public async Task A_notice_that_can_t_be_sent_leaves_the_passkey_and_logs_the_user_s_id_alone()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!);

        await factory.AddPasskeyAsync(factory.Tenant, user.Id);

        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        var added = Assert.Single(await EventsAsync(user), e => e.Action == AuditActions.UserPasskeyAdded);
        Assert.Equal("failed", AuditService.DataOf(added)["notice"]);
        Assert.True(factory.Logs.Contains($"The notice passkey_added to user {user.Id} couldn't be sent"));
        Assert.False(factory.Logs.Contains(user.Email!));
    }

    [Fact]
    public async Task Removing_a_passkey_signs_out_the_other_browsers_and_the_apps_and_keeps_this_one()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var (user, browser) = await SignedInAsync();
        using var _ = browser;
        var name = TestData.Unique("Phone");
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id, name);
        var kept = await factory.AddPasskeyAsync(factory.Tenant, user.Id, "Kept");
        var stored = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id), one => one.Name == name);
        using var lost = factory.CreateBrowser();
        await lost.UsePasskeyAsync(factory.Tenant, passkey);
        var pkce = Pkce.Create();
        var tokens = await Oidc.RedeemCodeAsync(lost.Http, client,
            Oidc.CodeFrom(await lost.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client), pkce);
        Assert.Contains(name, await browser.Http.GetStringAsync(Remove(stored.Id), Cancellation));

        var wrong = await browser.SubmitFormAsync(Remove(stored.Id), ("Password", "Not-my-Passw0rd"));
        Assert.Contains("That isn&#x27;t your current password.", await ReadAsync(wrong));
        Assert.Equal(2, (await factory.PasskeysOfAsync(factory.Tenant, user.Id)).Count);
        var response = await browser.SubmitFormAsync(Remove(stored.Id), ("Password", TestData.Password));

        Assert.Equal($"{List}?done=removed", Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(List)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await lost.GetAsync(List)).StatusCode);
        var refreshed = await Oidc.PostTokenRequestAsync(lost.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        var events = await EventsAsync(user);
        var removed = Assert.Single(events, e => e.Action == AuditActions.UserPasskeyRemoved);
        Assert.Equal(new Dictionary<string, string> { ["passkey_id"] = stored.Id.ToString() }, AuditService.DataOf(removed));
        Assert.Contains(events, e => e.Action == AuditActions.UserSessionsEnded && AuditService.DataOf(e)["cause"] == SessionEndCauses.PasskeyRemoved);

        using var later = factory.CreateBrowser();
        Assert.Contains(Passkeys.Refused, await ReadAsync(await later.UsePasskeyAsync(factory.Tenant, passkey)));
        Assert.Equal(HttpStatusCode.Redirect, (await later.UsePasskeyAsync(factory.Tenant, kept)).StatusCode);
    }

    [Fact]
    public async Task Where_a_second_factor_is_required_the_only_one_a_user_has_stays()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        var passkey = await factory.AddPasskeyAsync(tenant, user.Id);
        var only = Assert.Single(await factory.PasskeysOfAsync(tenant, user.Id));
        await factory.RequireMfaAsync(tenant, required: true);
        using var browser = factory.CreateBrowser();
        await browser.UsePasskeyAsync(tenant, passkey);
        var remove = tenant.Url($"Auth/Account/PasskeyRemove/{only.Id}");

        // The page says why and what to do, and asks for no password. The form posted by hand gets the same answer.
        var opened = await browser.Http.GetStringAsync(remove, Cancellation);
        var posted = await ReadAsync(await browser.PostWithTokenFromAsync(
            tenant.Url("Auth/Account/PasskeyAdd"), remove, ("Password", TestData.Password)));

        Assert.All(new[] { opened, posted }, page =>
        {
            Assert.Contains("this passkey is your only second step", page);
            Assert.Contains($"href=\"{tenant.Url("Auth/Account/PasskeyAdd")}\"", page);
            Assert.Contains($"href=\"{tenant.Url("Auth/Account/TwoStepSetup")}\"", page);
            Assert.DoesNotContain("name=\"Password\"", page);
        });
        Assert.Single(await factory.PasskeysOfAsync(tenant, user.Id));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);
        // Whoever knows the password alone is still asked for the passkey.
        using var thief = factory.CreateBrowser();
        await thief.TypePasswordAsync(tenant, user.Email!);
        Assert.Equal(tenant.Url("Auth/Account/LoginCode"),
            Oidc.PathOf((await thief.GetAsync(tenant.Url("Auth/Account/LoginSetup"))).Headers.Location!));
    }

    /// <summary>What lets a user remove a passkey after all.</summary>
    public enum WayOut
    {
        AnotherPasskey,
        AnApp,
        NoRequirement,
    }

    [Theory]
    [InlineData(WayOut.AnotherPasskey)]
    [InlineData(WayOut.AnApp)]
    [InlineData(WayOut.NoRequirement)]
    public async Task A_passkey_goes_once_it_isn_t_the_only_second_factor_required(WayOut way)
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        var passkey = await factory.AddPasskeyAsync(tenant, user.Id, "Old phone");
        var old = Assert.Single(await factory.PasskeysOfAsync(tenant, user.Id));
        (string, string)[] typed = [("Password", TestData.Password)];
        switch (way)
        {
            case WayOut.AnotherPasskey:
                passkey = await factory.AddPasskeyAsync(tenant, user.Id, "New phone");
                break;
            case WayOut.AnApp:
                typed = [.. typed, ("Code", (await factory.SetUpAuthenticatorAsync(tenant, user.Id)).RecoveryCodes[0])];
                break;
        }

        if (way is not WayOut.NoRequirement)
            await factory.RequireMfaAsync(tenant, required: true);
        using var browser = factory.CreateBrowser();
        await browser.UsePasskeyAsync(tenant, passkey);

        var response = await browser.SubmitFormAsync(tenant.Url($"Auth/Account/PasskeyRemove/{old.Id}"), typed);

        Assert.Equal($"{tenant.Url("Auth/Account/Passkeys")}?done=removed", Oidc.PathOf(response.Headers.Location!));
        Assert.DoesNotContain(await factory.PasskeysOfAsync(tenant, user.Id), one => one.Id == old.Id);
    }

    [Fact]
    public async Task Of_two_passkeys_removed_at_once_one_stays_where_a_second_factor_is_required()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        await factory.AddPasskeyAsync(tenant, user.Id);
        await factory.AddPasskeyAsync(tenant, user.Id);

        Task<PasskeyRemoval> RemoveAsync(Guid id) => factory.UseAsync<IServiceProvider, PasskeyRemoval>(tenant, async services =>
            await services.GetRequiredService<PasskeyService>().RemoveAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!, id, keptSessionId: Guid.NewGuid()));
        var removals = await Task.WhenAll((await factory.PasskeysOfAsync(tenant, user.Id)).Select(one => RemoveAsync(one.Id)));

        Assert.Single(removals, PasskeyRemoval.Removed);
        // The service refuses the last one itself, whatever a page checked before.
        var last = Assert.Single(await factory.PasskeysOfAsync(tenant, user.Id));
        Assert.Equal(PasskeyRemoval.OnlySecondFactor, await RemoveAsync(last.Id));
        Assert.Single(await factory.PasskeysOfAsync(tenant, user.Id));
    }

    [Fact]
    public async Task Another_user_s_passkey_can_t_be_seen_or_removed()
    {
        var owner = await factory.CreateUserAsync(factory.Tenant);
        await factory.AddPasskeyAsync(factory.Tenant, owner.Id, "Theirs");
        var theirs = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, owner.Id));
        var (_, browser) = await SignedInAsync();
        using var __ = browser;

        Assert.DoesNotContain("Theirs", await browser.Http.GetStringAsync(List, Cancellation));
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(Remove(theirs.Id))).StatusCode);
        var posted = await browser.PostWithTokenFromAsync(Add, Remove(theirs.Id), ("Password", TestData.Password));

        Assert.Equal(HttpStatusCode.NotFound, posted.StatusCode);
        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, owner.Id));
    }

    [Fact]
    public async Task A_new_password_from_an_emailed_link_keeps_the_passkeys_and_says_so()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var without = await factory.CreateUserAsync(factory.Tenant);

        var page = await SetPasswordByLinkAsync(user);

        Assert.Contains("Passkeys on this account: 1. They still sign in.", page);
        Assert.DoesNotContain("Passkeys on this account", await SetPasswordByLinkAsync(without));
        using var browser = factory.CreateBrowser();
        Assert.Equal(HttpStatusCode.Redirect, (await browser.UsePasskeyAsync(factory.Tenant, passkey)).StatusCode);
    }

    [Fact]
    public async Task Erasing_a_user_deletes_their_passkeys()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);

        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async admin =>
        {
            await admin.EraseAsync((await admin.FindAsync(user.Id))!, Cancellation);
            return true;
        });

        Assert.Equal(0, await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db => db.Passkeys.CountAsync(one => one.UserId == user.Id, Cancellation)));
    }

    private async Task<string> SetPasswordByLinkAsync(User user)
    {
        var secret = await factory.UseAsync<IServiceProvider, string>(factory.Tenant, async services =>
        {
            var stored = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!;
            return await services.GetRequiredService<ActionTokenService>().IssueAsync(stored, ActionPurpose.PasswordReset, cancellationToken: Cancellation);
        });
        using var browser = factory.CreateBrowser();
        var link = factory.Tenant.Url($"Auth/Account/Action?token={Uri.EscapeDataString(secret)}");
        return await ReadAsync(await browser.SubmitFormAsync(link,
            ("Token", secret), ("Input.Password", NewPassword), ("Input.ConfirmPassword", NewPassword)));
    }

    private async Task<(User User, TestBrowser Browser)> SignedInAsync()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        return (user, browser);
    }

    // The first step: what the second one asks the browser.
    private async Task<PasskeyQuestion> TypePasswordAsync(TestBrowser browser) =>
        Passkeys.QuestionOn(await ReadAsync(await browser.SubmitFormAsync(Add, ("Password", TestData.Password))));

    private Task<HttpResponseMessage> PostPasskeyAsync(TestBrowser browser, string answer, string challenge, string name = "Laptop") =>
        browser.PostWithTokenFromAsync(Add, $"{Add}?handler=Passkey", ("Name", name), ("PasskeyAnswer", answer), ("PasskeyChallenge", challenge));

    private Task<List<AuditEvent>> EventsAsync(User user) => factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
