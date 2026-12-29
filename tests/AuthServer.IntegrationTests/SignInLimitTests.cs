using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0023 at sign-in: failures per IP address across accounts and tenants, checks at once, attempts per typed email address, and one
/// answer, after one password hash, for every refused password. (What an IP address is: <see cref="ClientAddressLimitTests"/>.)
/// </summary>
public sealed class SignInLimitTests(AuthServerFactory factory)
{
    private const string Wrong = "Not-my-Passw0rd";
    private const string Attacker = "198.51.100.1";
    private const string Elsewhere = "198.51.100.2";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Failures_from_one_address_count_across_accounts_and_tenants_and_then_refuse_the_right_password_too()
    {
        var (first, second) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        var (user, other) = (await factory.CreateUserAsync(first), await factory.CreateUserAsync(second));
        await using var server = factory.WithLimits([("FailedSignInsPerIp:Permits", "3"), ("FailedSignInsPerIp:Window", "00:15:00")]);
        using var browser = AuthServerFactory.CreateBrowser(server, Attacker);

        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(first, user.Email!, Wrong));
        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(first, Limits.Nobody, Wrong));
        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(second, other.Email!, Wrong));
        var known = await browser.TypePasswordAsync(first, user.Email!);
        var unknown = await browser.TypePasswordAsync(first, Limits.Nobody, Wrong);
        using var elsewhere = AuthServerFactory.CreateBrowser(server, Elsewhere);
        var fromElsewhere = await elsewhere.TypePasswordAsync(first, user.Email!);

        // One more every 5 minutes: 3 per 15.
        await Limits.AssertLimitedAsync(known, retryAfter: 300);
        await Limits.AssertLimitedAsync(unknown, retryAfter: 300);
        Assert.Equal(1, await factory.SessionCountAsync(first, user.Id));
        Assert.Equal(HttpStatusCode.Redirect, fromElsewhere.StatusCode);
        // The refused attempts are one event, which names no one, and no failed sign-in.
        var events = await factory.AuditEventsAsync(first, e => e.ActorType == AuditActorTypes.Anonymous);
        Assert.Equal(2, events.Count(e => e.Action == AuditActions.UserSignInFailed));
        var limited = Assert.Single(events, e => e.Action == AuditActions.RequestLimited);
        Assert.Equal((AuditReasons.FailedSignIns, AuditOutcomes.Failure), (limited.Reason, limited.Outcome));
        Assert.Equal((null, null), (limited.SubjectId, limited.Data));
        Assert.Equal(IPAddress.Parse(Attacker), limited.IpAddress);
        Assert.False(factory.Logs.Contains(user.Email!));
        Assert.False(factory.Logs.Contains(Attacker));
    }

    [Fact]
    public async Task A_spent_budget_lets_sign_ins_through_again_later()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await using var server = factory.WithLimits([("FailedSignInsPerIp:Permits", "1"), ("FailedSignInsPerIp:Window", "00:00:03")]);
        using var browser = AuthServerFactory.CreateBrowser(server, Attacker);
        await browser.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);
        await Limits.AssertLimitedAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!), retryAfter: 3);

        await TestData.EventuallyAsync(async () =>
            (await browser.TypePasswordAsync(factory.Tenant, user.Email!)).StatusCode == HttpStatusCode.Redirect);
    }

    [Fact]
    public async Task Right_passwords_dont_count_against_their_address()
    {
        var address = AuthServerFactory.NewAddress();
        for (var i = 0; i < 4; i++)
        {
            // An unconfirmed account's right password isn't a failure either, though it opens no session.
            var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: i % 2 == 0);
            using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, address);
            var response = await browser.TypePasswordAsync(factory.Tenant, user.Email!);
            Assert.Equal(i % 2 == 0 ? HttpStatusCode.Redirect : HttpStatusCode.OK, response.StatusCode);
        }
    }

    [Fact]
    public async Task Failures_sent_at_once_pass_the_budget_by_no_more_than_the_places()
    {
        var tenant = await factory.CreateTenantAsync();
        await using var server = factory.WithLimits([("FailedSignInsPerIp:Permits", "5"), ("ChecksAtOncePerIp", "3")]);
        var browsers = Enumerable.Range(0, 30).Select(_ => AuthServerFactory.CreateBrowser(server, Attacker)).ToList();

        var responses = await Task.WhenAll(browsers.Select(browser => browser.TypePasswordAsync(tenant, Limits.Nobody, Wrong)));

        var checkedCount = responses.Count(response => response.StatusCode == HttpStatusCode.OK);
        Assert.InRange(checkedCount, 5, 7);
        Assert.Equal(30 - checkedCount, responses.Count(response => response.StatusCode == HttpStatusCode.TooManyRequests));
        Assert.Equal(checkedCount, (await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserSignInFailed)).Count);
        browsers.ForEach(browser => browser.Dispose());
    }

    // Four checked at the same moment each see the one attempt that came back. All four count, so the next three refills pay for them.
    [Fact]
    public async Task Failures_that_keep_coming_at_once_get_no_more_than_the_budget_refills()
    {
        await using var server = factory.WithLimits(
            [("FailedSignInsPerIp:Permits", "1"), ("FailedSignInsPerIp:Window", "00:00:01"), ("ChecksAtOncePerIp", "4")]);
        var browsers = Enumerable.Range(0, 8).Select(_ => AuthServerFactory.CreateBrowser(server, Attacker)).ToList();
        await Task.WhenAll(browsers.Select(browser => browser.GetAsync(factory.Tenant.Url("Auth/Account/Login"))));
        var watch = Stopwatch.StartNew();

        var checkedCount = 0;
        while (watch.Elapsed < TimeSpan.FromSeconds(6))
        {
            var responses = await Task.WhenAll(browsers.Select(browser => browser.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong)));
            checkedCount += responses.Count(response => response.StatusCode == HttpStatusCode.OK);
        }

        // The budget, the three others that ran with its last one, and one more a second (one for the clocks' sake).
        Assert.InRange(checkedCount, 4, 1 + 3 + (int)watch.Elapsed.TotalSeconds + 1);
        browsers.ForEach(browser => browser.Dispose());
    }

    // Identity's own sign-in looks the account up again: finding one then, it started the sign-in over, which waited for a place that
    // the same request held. Four of those stopped every sign-in from their address.
    [Fact]
    public async Task An_account_created_while_its_address_is_checked_doesnt_make_the_sign_in_wait_for_itself()
    {
        var tenant = await factory.CreateTenantAsync();
        var gate = new HashGate();
        await using var server = factory.WithLimits([("ChecksAtOncePerIp", "1")],
            services => services.AddSingleton(gate).AddScoped<IPasswordHasher<User>, GatedHasher>());
        using var browser = AuthServerFactory.CreateBrowser(server, Attacker);
        using var opened = gate;
        var email = Limits.Nobody;

        gate.Close();
        var signIn = browser.TypePasswordAsync(tenant, email, Wrong);
        await gate.WaitForAsync(1);
        await factory.CreateUserAsync(tenant, email: email);
        gate.Open();

        await Limits.AssertRefusedPasswordAsync(await signIn.WaitAsync(TimeSpan.FromSeconds(20), Cancellation));
        // Its place is free again, and it was one attempt on an unknown address.
        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(tenant, email, Wrong).WaitAsync(TimeSpan.FromSeconds(20), Cancellation));
        var reasons = (await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserSignInFailed)).Select(e => e.Reason).Order();
        Assert.Equal([AuditReasons.UnknownAccount, AuditReasons.WrongPassword], reasons);
    }

    // ADR-0034: checking a document costs more than reading a code, and anyone can write one.
    [Fact]
    public async Task A_saml_answer_waits_for_one_of_its_address_s_places()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var person = SamlConnection.Person((await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail())).Email!);
        var other = SamlConnection.Person((await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail())).Email!);
        var gate = new HashGate();
        await using var server = factory.WithLimits([("ChecksAtOncePerIp", "1")],
            services => services.AddSingleton(gate).AddScoped<IPasswordHasher<User>, GatedHasher>());
        using var password = AuthServerFactory.CreateBrowser(server, Attacker);
        using var browser = AuthServerFactory.CreateBrowser(server, Attacker);
        using var elsewhere = AuthServerFactory.CreateBrowser(server, AuthServerFactory.NewAddress());
        using var opened = gate;
        var ask = await browser.GoToSamlAsync(connection);

        gate.Close();
        var holdsThePlace = password.TypePasswordAsync(connection.Tenant, Limits.Nobody, Wrong);
        await gate.WaitForAsync(1);
        var answer = browser.AnswerAsync(server, connection, ask, person);
        await elsewhere.SignInWithSamlAsync(server, connection, other);
        Assert.False(answer.IsCompleted);
        gate.Open();

        await Limits.AssertRefusedPasswordAsync(await holdsThePlace.WaitAsync(TimeSpan.FromSeconds(20), Cancellation));
        var finished = await browser.FinishAsync(connection, await answer.WaitAsync(TimeSpan.FromSeconds(20), Cancellation));
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(finished.Headers.Location!));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Attempts_for_one_email_address_are_limited_whoever_sends_them_and_whether_or_not_it_has_an_account(bool known)
    {
        var (tenant, otherTenant) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        var email = known ? (await factory.CreateUserAsync(tenant)).Email! : Limits.Nobody;
        var neighbor = await factory.CreateUserAsync(tenant);
        await factory.CreateUserAsync(otherTenant, email: email);
        await using var server = factory.WithLimits([("SignInsPerEmail:Permits", "3")]);
        async Task<HttpResponseMessage> TryAsync(TestTenant at, string address, string typed)
        {
            using var browser = AuthServerFactory.CreateBrowser(server, address);
            return await browser.TypePasswordAsync(at, typed);
        }

        // Right passwords count too. However the address is typed, it's one address.
        foreach (var (address, typed) in new[] { (Attacker, email), (Elsewhere, email.ToUpperInvariant()), ("198.51.100.3", email) })
            Assert.Equal(known ? HttpStatusCode.Redirect : HttpStatusCode.OK, (await TryAsync(tenant, address, typed)).StatusCode);

        // 30 per 5 minutes by default; here 3, so one more every 100 seconds.
        await Limits.AssertLimitedAsync(await TryAsync(tenant, "198.51.100.4", email), retryAfter: 100);
        Assert.Equal(HttpStatusCode.Redirect, (await TryAsync(tenant, "198.51.100.4", neighbor.Email!)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await TryAsync(otherTenant, "198.51.100.4", email)).StatusCode);
        var limited = Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.RequestLimited));
        Assert.Equal((AuditReasons.SignIns, null, null), (limited.Reason, limited.SubjectId, limited.Data));
    }

    [Fact]
    public async Task Every_refused_password_gets_one_answer_and_costs_one_hash()
    {
        var hashes = new HashCounter();
        await using var server = factory.WithLimits([], services => services.AddSingleton(hashes).AddScoped<IPasswordHasher<User>, CountingHasher>());
        var known = await factory.CreateUserAsync(factory.Tenant);
        var unconfirmed = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var locked = await factory.CreateUserAsync(factory.Tenant);
        var lockedUnconfirmed = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var disabled = await factory.CreateUserAsync(factory.Tenant);
        var withoutPassword = await factory.CreateUserAsync(factory.Tenant);
        var blocked = await factory.CreateUserAsync(factory.Tenant);
        var blockedAndLocked = await factory.CreateUserAsync(factory.Tenant);
        await ChangeAsync(blocked, (users, user) =>
        {
            user.FailedPasswords = PasswordRules.MaxFailures;
            return users.UpdateAsync(user);
        });
        await ChangeAsync(blockedAndLocked, (users, user) =>
        {
            user.FailedPasswords = PasswordRules.MaxFailures;
            return users.SetLockoutEndDateAsync(user, TimeProvider.System.GetUtcNow().AddMinutes(5));
        });
        await ChangeAsync(locked, (users, user) => users.SetLockoutEndDateAsync(user, TimeProvider.System.GetUtcNow().AddMinutes(5)));
        await ChangeAsync(lockedUnconfirmed, (users, user) => users.SetLockoutEndDateAsync(user, TimeProvider.System.GetUtcNow().AddMinutes(5)));
        await ChangeAsync(withoutPassword, (users, user) => users.RemovePasswordAsync(user));
        await ChangeAsync(disabled, (users, user) =>
        {
            user.DisabledAt = TimeProvider.System.GetUtcNow();
            return users.UpdateAsync(user);
        });
        using var browser = AuthServerFactory.CreateBrowser(server);

        foreach (var (name, email) in new[]
                 {
                     (nameof(known), known.Email!), (nameof(unconfirmed), unconfirmed.Email!), (nameof(locked), locked.Email!),
                     (nameof(lockedUnconfirmed), lockedUnconfirmed.Email!), (nameof(disabled), disabled.Email!),
                     (nameof(withoutPassword), withoutPassword.Email!), (nameof(blocked), blocked.Email!),
                     (nameof(blockedAndLocked), blockedAndLocked.Email!), ("unknown", Limits.Nobody),
                 })
        {
            var typed = TestData.Unique("Wrong");
            await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, email, typed));
            Assert.True(hashes.Of(typed) == 1, $"{name}: {hashes.Of(typed)} hashes.");
        }

        // The right password tells no more about an account that's locked or disabled, or whose password is blocked (ADR-0024).
        var checkedSoFar = hashes.Of(TestData.Password);
        foreach (var user in new[] { locked, disabled, blocked, blockedAndLocked })
        {
            await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, user.Email!));
            Assert.Equal(++checkedSoFar, hashes.Of(TestData.Password));
        }
    }

    [Fact]
    public async Task Checks_wait_for_a_place_and_are_refused_once_too_many_wait()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        var gate = new HashGate();
        await using var server = factory.WithLimits([("ChecksAtOncePerIp", "1")],
            services => services.AddSingleton(gate).AddScoped<IPasswordHasher<User>, GatedHasher>());
        using var signedIn = AuthServerFactory.CreateBrowser(server, Attacker);
        await signedIn.SignInAsync(tenant, user.Email!, TestData.Password);
        using var guesser = AuthServerFactory.CreateBrowser(server, Attacker);
        // One antiforgery cookie for all of its forms: first visits at once would each get their own.
        await guesser.GetAsync(tenant.Url("Auth/Account/Login"));
        using var opened = gate;

        // One is being checked, and the 100 others wait: the next is refused at once.
        gate.Close();
        // They wait without a database connection: they are more than the server's pool holds (40), and other requests still go through.
        var waiting = Enumerable.Range(0, 102).Select(_ => guesser.TypePasswordAsync(tenant, Limits.Nobody, Wrong)).ToList();
        var refused = await await Task.WhenAny(waiting);
        await Limits.AssertLimitedAsync(refused, retryAfter: 5);

        // The password asked again takes a place too, and another address has places of its own.
        var changing = await signedIn.SubmitFormAsync(tenant.Url("Auth/Account/ChangePassword"),
            ("Input.CurrentPassword", TestData.Password), ("Input.NewPassword", "another phrase entirely"), ("Input.ConfirmPassword", "another phrase entirely"));
        await Limits.AssertLimitedAsync(changing, retryAfter: 5);
        using var elsewhere = AuthServerFactory.CreateBrowser(server, Elsewhere);
        var fromElsewhere = elsewhere.TypePasswordAsync(tenant, Limits.Nobody, Wrong);
        await gate.WaitForAsync(2);
        Assert.Equal(2, gate.Waiting);
        gate.Open();

        var responses = await Task.WhenAll(waiting);
        Assert.Equal(101, responses.Count(response => response.StatusCode == HttpStatusCode.OK));
        Assert.Equal(HttpStatusCode.OK, (await fromElsewhere).StatusCode);
        var limited = Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.RequestLimited));
        Assert.Equal(AuditReasons.ChecksAtOnce, limited.Reason);
        Assert.True((await factory.StoredUserAsync(tenant, user.Id))!.SecurityStamp == user.SecurityStamp);
    }

    [Fact]
    public async Task A_wrong_code_counts_and_a_spent_budget_refuses_the_right_one()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        await browser.TypePasswordAsync(factory.Tenant, user.Email!);

        var wrong = await browser.TypeCodeAsync(factory.Tenant, Totp.WrongCode(authenticator.Key));
        var right = await browser.TypeCodeAsync(factory.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Equal(HttpStatusCode.OK, wrong.StatusCode);
        await Limits.AssertLimitedAsync(right);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Equal(1, (await factory.StoredUserAsync(factory.Tenant, user.Id))!.AccessFailedCount);
    }

    [Fact]
    public async Task A_setup_at_sign_in_is_limited_like_a_code()
    {
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var user = await factory.CreateUserAsync(tenant);
        using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        await browser.TypePasswordAsync(tenant, user.Email!);
        var setupUrl = tenant.Url("Auth/Account/LoginSetup");
        var (key, setupKey) = TwoStep.KeyOn(await browser.Http.GetStringAsync(setupUrl, Cancellation));

        await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.WrongCode(key)));
        var right = await browser.SubmitFormAsync(setupUrl, ("SetupKey", setupKey), ("Code", Totp.Code(key)));

        await Limits.AssertLimitedAsync(right);
        Assert.False((await factory.StoredUserAsync(tenant, user.Id))!.TwoFactorEnabled);
    }

    // Lockout outlives a new password (ADR-0014), and the sign-in page no longer says that an account is locked.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Setting_a_password_through_a_link_says_to_wait_when_the_account_is_locked(bool locked)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        for (var attempt = 0; attempt < (locked ? 5 : 4); attempt++)
            await browser.TypePasswordAsync(factory.Tenant, user.Email!, Wrong);
        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));
        var link = TestData.LinkIn(await factory.Emails.WaitForAsync(user.Email!));

        var page = await ReadAsync(await browser.PostWithTokenFromAsync(link, factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", "another phrase entirely"), ("Input.ConfirmPassword", "another phrase entirely")));

        const string wait = "This account had too many failed attempts to sign in: wait a few minutes before you sign in.";
        const string now = "You can now sign in with it.";
        Assert.Contains(locked ? wait : now, page);
        Assert.DoesNotContain(locked ? now : wait, page);
    }

    private Task<IdentityResult> ChangeAsync(User user, Func<UserManager<User>, User, Task<IdentityResult>> change) =>
        factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
        {
            var result = await change(users, (await users.FindByIdAsync(user.Id.ToString()))!);
            Assert.True(result.Succeeded);
            return result;
        });

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);

    /// <summary>How many times each typed password was checked against a hash.</summary>
    private sealed class HashCounter
    {
        private readonly ConcurrentDictionary<string, int> _checks = new(StringComparer.Ordinal);

        public void Add(string typed) => _checks.AddOrUpdate(typed, 1, (_, count) => count + 1);

        public int Of(string typed) => _checks.GetValueOrDefault(typed);
    }

    private sealed class CountingHasher(HashCounter counter) : IPasswordHasher<User>
    {
        private readonly PasswordHasher<User> _hasher = new();

        public string HashPassword(User user, string password) => _hasher.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(User user, string hashedPassword, string providedPassword)
        {
            counter.Add(providedPassword);
            return _hasher.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }

    /// <summary>Holds every password check while it's closed.</summary>
    private sealed class HashGate : IDisposable
    {
        private readonly ManualResetEventSlim _open = new(initialState: true);
        private int _waiting;

        public int Waiting => Volatile.Read(ref _waiting);

        public void Close() => _open.Reset();

        public void Open() => _open.Set();

        // Lets go whatever waits, so that a failed test ends at once. Not disposed: a late check may still pass.
        public void Dispose() => Open();

        public Task WaitForAsync(int waiting) => TestData.EventuallyAsync(() => Task.FromResult(Waiting >= waiting));

        public void Pass()
        {
            Interlocked.Increment(ref _waiting);
            _open.Wait(TimeSpan.FromSeconds(60));
            Interlocked.Decrement(ref _waiting);
        }
    }

    // A wrong password's check costs nothing here, so the hundred that wait go quickly.
    private sealed class GatedHasher(HashGate gate) : IPasswordHasher<User>
    {
        private readonly PasswordHasher<User> _hasher = new();

        public string HashPassword(User user, string password) => _hasher.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(User user, string hashedPassword, string providedPassword)
        {
            gate.Pass();
            return providedPassword == Wrong
                ? PasswordVerificationResult.Failed
                : _hasher.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }
}
