using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0035: guesses made here count in the directory, which locks people out of everything at its own number. AuthServer stops before,
/// however they are sent, and ADR-0023's limits apply as for a password that is checked here.
/// </summary>
public sealed class DirectoryGuessesTests(AuthServerFactory factory)
{
    private const string Wrong = "not their password";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task At_the_connection_s_number_nothing_more_is_sent_until_30_minutes_after_the_last_wrong_password()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 3);
        var (other, tenant) = (connection.NewPerson(), connection.Tenant);
        await factory.CreateUserAsync(tenant, email: other.Mail[0]);
        var clock = new MovedClock();
        await using var later = ServerWith(clock);
        using var browser = AuthServerFactory.CreateBrowser(later);
        for (var i = 0; i < 3; i++)
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong));

        foreach (var minutes in new[] { 0, 15, 29 })
        {
            clock.Ahead = TimeSpan.FromMinutes(minutes);
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password));
        }

        Assert.Equal([Wrong, Wrong, Wrong], directory.PasswordsFor(person));
        Assert.Equal("too_many_wrong", await LastErrorAsync(connection));
        // It's about them alone.
        using var theirs = AuthServerFactory.CreateBrowser(later);
        await theirs.SignInWithDirectoryAsync(connection, other);

        // The refusals in between didn't make it last longer.
        clock.Ahead = TimeSpan.FromMinutes(31);
        await browser.SignInWithDirectoryAsync(connection, person);
        Assert.Equal(0, await factory.AttemptsAsync(connection, person));
    }

    [Fact]
    public async Task The_right_password_puts_the_count_back_to_zero()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 2);

        for (var i = 0; i < 3; i++)
        {
            using var browser = factory.CreateBrowser();
            await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong);
            Assert.Equal(1, await factory.AttemptsAsync(connection, person));
            await browser.SignInWithDirectoryAsync(connection, person);
            Assert.Equal(0, await factory.AttemptsAsync(connection, person));
        }
    }

    [Fact]
    public async Task Each_connection_counts_for_itself()
    {
        await using var directory = new FakeDirectory();
        var (first, second) = (await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory), await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory));
        await factory.ChangeConnectionAsync(first, new ConnectionChanges(Ldap: new LdapChanges(MaxWrongPasswords: 1)));
        var person = directory.Add(FakeDirectory.Person(first.NewEmail()) with { Mail = [first.NewEmail(), second.NewEmail()] });
        await factory.CreateUserAsync(second.Tenant, email: person.Mail[1]);
        using var browser = factory.CreateBrowser();

        await browser.TypeDirectoryPasswordAsync(first, person.Mail[0], Wrong);
        var signedIn = await browser.TypeDirectoryPasswordAsync(second, person.Mail[1], person.Password);

        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        Assert.Equal((1, 0), (await factory.AttemptsAsync(first, person), await factory.AttemptsAsync(second, person)));
    }

    // Each is counted before it's sent: while the directory still thinks about three, nobody gets a fourth in.
    [Fact]
    public async Task Passwords_sent_at_once_even_to_two_servers_stop_at_the_number()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 3);
        var answers = new TaskCompletionSource();
        directory.OnBindAsync = name => name == person.Name ? answers.Task : Task.CompletedTask;
        await using var second = factory.WithWebHostBuilder(_ => { });
        var browsers = Enumerable.Range(0, 12).Select(i => AuthServerFactory.CreateBrowser(i % 2 == 0 ? factory : second)).ToList();

        var sending = browsers.Select(browser => browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong)).ToList();
        await TestData.EventuallyAsync(() => Task.FromResult(sending.Count(task => task.IsCompleted) == 9 && directory.PasswordsFor(person).Count == 3));
        answers.SetResult();
        await Task.WhenAll(sending);

        foreach (var (browser, task) in browsers.Zip(sending))
            await browser.AssertDirectoryRefusedAsync(connection, await task);
        Assert.Equal(3, directory.PasswordsFor(person).Count);
        Assert.Equal(3, await factory.AttemptsAsync(connection, person));
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task The_right_password_takes_back_only_the_attempts_before_it()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        using var browser = factory.CreateBrowser();
        await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong);
        var answer = new TaskCompletionSource();
        directory.OnBindAsync = _ => directory.PasswordsFor(person).Count == 2 ? answer.Task : Task.CompletedTask;

        var signingIn = browser.SignInWithDirectoryAsync(connection, person);
        await TestData.EventuallyAsync(() => Task.FromResult(directory.PasswordsFor(person).Count == 2));
        using var guessing = factory.CreateBrowser();
        await guessing.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong);
        Assert.Equal(3, await factory.AttemptsAsync(connection, person));
        answer.SetResult();
        await signingIn;

        Assert.Equal(1, await factory.AttemptsAsync(connection, person));
    }

    [Fact]
    public async Task Only_what_the_directory_says_it_didn_t_count_doesn_t_count_here()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 2);
        using var browser = factory.CreateBrowser();
        await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong);

        // It has no time for it, then says that the password was right, but must be changed.
        directory.Spoil = (_, number, answer) => number == 3 ? FakeDirectory.Result(number, 1, 51) : answer;
        for (var i = 0; i < 3; i++)
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong), Ldap.Unreachable);
        directory.Spoil = null;
        person.RefusedWith = "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 773, v3839";
        for (var i = 0; i < 3; i++)
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password));

        Assert.Equal("password_expired", await LastErrorAsync(connection));
        Assert.Equal(7, directory.PasswordsFor(person).Count);
        // The one before stays.
        Assert.Equal(1, await factory.AttemptsAsync(connection, person));
    }

    // The directory had each of them, and may have counted it (ADR-0036).
    [Fact]
    public async Task A_password_that_gets_no_answer_counts()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 2);
        using var browser = factory.CreateBrowser();

        directory.Spoil = (_, number, answer) => number == 3 ? null : answer;
        for (var i = 0; i < 2; i++)
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong), Ldap.Unreachable);
        directory.Spoil = null;
        await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password));

        Assert.Equal("too_many_wrong", await LastErrorAsync(connection));
        Assert.Equal([Wrong, Wrong], directory.PasswordsFor(person));
    }

    // Else someone who hangs up in time would guess without end: the directory counted each.
    [Fact]
    public async Task An_attempt_whose_browser_went_away_still_counts()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        var answer = new TaskCompletionSource();
        directory.OnBindAsync = _ => answer.Task;
        using var browser = factory.CreateBrowser();

        var sending = browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong);
        await TestData.EventuallyAsync(() => Task.FromResult(directory.PasswordsFor(person).Count == 1));
        browser.Http.CancelPendingRequests();
        // The test server's own handler only gives up on the request once the page is done with it.
        answer.SetResult();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => sending);

        // The answer was read, and the count is what it was before it.
        await TestData.EventuallyAsync(() => Task.FromResult(directory.Goodbyes == 1));
        Assert.Equal(1, await factory.AttemptsAsync(connection, person));
    }

    [Fact]
    public async Task Failures_at_the_directory_count_against_their_IP_address_with_those_here()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        var local = await factory.CreateUserAsync(connection.Tenant);
        using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());

        // A directory that is down is nobody's failure, nor is a right password.
        directory.Spoil = (_, _, _) => null;
        await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password), Ldap.Unreachable);
        directory.Spoil = null;
        await browser.SignInWithDirectoryAsync(connection, person);
        using var guessing = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        await guessing.AssertDirectoryRefusedAsync(connection, await guessing.TypeDirectoryPasswordAsync(connection, connection.NewEmail("nobody"), Wrong));
        var calls = directory.Connections;

        await Limits.AssertLimitedAsync(await guessing.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password));
        await Limits.AssertLimitedAsync(await guessing.TypePasswordAsync(connection.Tenant, local.Email!));

        Assert.Equal(calls, directory.Connections);
        using var elsewhere = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        await elsewhere.SignInWithDirectoryAsync(connection, person);
    }

    // No limit stops who goes on when nothing can be checked, and the events are kept for a year.
    [Fact]
    public async Task A_directory_that_is_down_leaves_one_event_for_each_IP_address_not_for_each_attempt()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        var other = await factory.ConnectDirectoryAsync(connection.Tenant, directory);
        async Task TryAsync(LdapTestConnection at, string from, int times)
        {
            using var browser = AuthServerFactory.CreateBrowser(factory, from);
            for (var i = 0; i < times; i++)
                await browser.AssertDirectoryRefusedAsync(at, await browser.TypeDirectoryPasswordAsync(at, at.NewEmail("nobody"), Wrong), Ldap.Unreachable);
        }

        var (first, second) = (AuthServerFactory.NewAddress(), AuthServerFactory.NewAddress());
        directory.Spoil = (_, _, _) => null;
        await TryAsync(connection, first, 5);
        await TryAsync(connection, second, 3);
        await TryAsync(other, first, 3);

        var events = await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal(3, events.Count);
        Assert.All(events, e => Assert.Equal("unreachable", AuditService.DataOf(e)["error"]));

        // What is checked still leaves one each.
        directory.Spoil = null;
        using var guessing = AuthServerFactory.CreateBrowser(factory, first);
        for (var i = 0; i < 2; i++)
            await guessing.TypeDirectoryPasswordAsync(connection, person.Mail[0], Wrong);
        Assert.Equal(5, (await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed)).Count);
    }

    // Identity can't normalize them, for the count of an address: they were an error page, counted nowhere.
    [Fact]
    public async Task What_can_t_be_an_address_gets_the_one_answer_and_counts_as_one()
    {
        await using var directory = new FakeDirectory();
        var (connection, _) = await ConnectAsync(directory, most: 5);
        await using var server = factory.WithLimits([("SignInsPerEmail:Permits", "3")]);
        using var browser = AuthServerFactory.CreateBrowser(server, AuthServerFactory.NewAddress());

        foreach (var name in new[] { "a" + new string('\u0301', 300), "a\uFFFE", new string('é', 300) })
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, $"{name}@{connection.Domain}", Wrong));

        await Limits.AssertLimitedAsync(await browser.TypeDirectoryPasswordAsync(connection, $"b\uFFFE@{connection.Domain}", Wrong));
    }

    [Fact]
    public async Task Attempts_for_one_address_are_limited_whoever_sends_them()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        await using var server = factory.WithLimits([("SignInsPerEmail:Permits", "2")]);
        async Task<HttpResponseMessage> TryAsync(string address)
        {
            using var browser = AuthServerFactory.CreateBrowser(server, AuthServerFactory.NewAddress());
            return await browser.TypeDirectoryPasswordAsync(connection, address, person.Password);
        }

        Assert.Equal(HttpStatusCode.Redirect, (await TryAsync(person.Mail[0])).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await TryAsync($"  {person.Mail[0].ToUpperInvariant()} ")).StatusCode);
        await Limits.AssertLimitedAsync(await TryAsync(person.Mail[0]));

        Assert.Equal(2, directory.PasswordsFor(person).Count);
    }

    // The page checks two passwords, one after the other: with one place for each IP address, the second mustn't wait for the first's.
    [Fact]
    public async Task An_administrator_s_page_goes_through_the_same_limits()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        var administrator = await factory.CreateUserAsync(connection.Tenant, isAdministrator: true);
        await using var server = factory.WithLimits([("FailedSignInsPerIp:Permits", "1"), ("ChecksAtOncePerIp", "1")]);
        var page = connection.Tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}");
        using var browser = AuthServerFactory.CreateBrowser(server, AuthServerFactory.NewAddress());
        await browser.SignInAsync(connection.Tenant, administrator.Email!, TestData.Password);
        Task<HttpResponseMessage> LinkAsync(string password) =>
            browser.SubmitFormAsync(page, ("Password", TestData.Password), ("Address", person.Mail[0]), ("DirectoryPassword", password));

        var wrong = await LinkAsync(Wrong);
        var limited = await LinkAsync(person.Password);

        Assert.Contains(Ldap.Refused, WebUtility.HtmlDecode(await wrong.Content.ReadAsStringAsync(Cancellation)));
        Assert.Equal(HttpStatusCode.TooManyRequests, limited.StatusCode);
        Assert.Equal([Wrong], directory.PasswordsFor(person));
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, administrator.Id));
        // A guess at someone's work password leaves a trace, with who made it.
        var refusal = Assert.Single(await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed));
        Assert.Equal((AuditReasons.ProviderRefused, administrator.Id.ToString(), "wrong_password"),
            (refusal.Reason, refusal.ActorId, AuditService.DataOf(refusal)["error"]));
    }

    // One place for each IP address: an office whose directory is down still signs in with the passwords that are checked here.
    [Fact]
    public async Task A_directory_that_takes_its_time_doesn_t_hold_back_the_passwords_checked_here()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        var administrator = await factory.CreateUserAsync(connection.Tenant, isAdministrator: true);
        await using var server = factory.WithLimits([("ChecksAtOncePerIp", "1")]);
        var answer = new TaskCompletionSource();
        directory.OnBindAsync = _ => answer.Task;
        var office = AuthServerFactory.NewAddress();
        using var waiting = AuthServerFactory.CreateBrowser(server, office);
        using var browser = AuthServerFactory.CreateBrowser(server, office);

        var signingIn = waiting.SignInWithDirectoryAsync(connection, person);
        await TestData.EventuallyAsync(() => Task.FromResult(directory.PasswordsFor(person).Count == 1));
        await browser.SignInAsync(connection.Tenant, administrator.Email!, TestData.Password);
        Assert.False(signingIn.IsCompleted);
        answer.SetResult();
        await signingIn;
    }

    // A directory hangs up on a long one, or takes its time: whoever sent it would learn whether there was someone to try it for.
    [Fact]
    public async Task A_password_or_an_address_that_is_too_long_is_refused_whoever_it_s_for_and_never_sent()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 5);
        using var browser = factory.CreateBrowser();

        foreach (var password in new[] { new string('a', 1025), new string('é', 513), new string('a', 3 * 1024 * 1024) })
        {
            foreach (var address in new[] { person.Mail[0], connection.NewEmail("nobody") })
                await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, address, password));
        }

        await browser.AssertDirectoryRefusedAsync(
            connection, await browser.TypeDirectoryPasswordAsync(connection, new string('a', 256) + person.Mail[0], person.Password));
        Assert.Equal(0, directory.Connections);
        Assert.Equal(7, (await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed)).Count);

        // They count for the IP address as any other.
        using var guessing = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        await guessing.TypeDirectoryPasswordAsync(connection, person.Mail[0], new string('a', 1025));
        await Limits.AssertLimitedAsync(await guessing.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password));

        // The longest that goes there is as long for nobody.
        var longest = new string('a', 1024);
        await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], longest);
        await browser.TypeDirectoryPasswordAsync(connection, connection.NewEmail("nobody"), longest);
        Assert.Equal([longest], directory.PasswordsFor(person));
        var (_, decoy) = directory.Binds.Last();
        Assert.Equal(longest.Length, decoy.Length);
        Assert.NotEqual(longest, decoy);
    }

    // Someone in the directory with an account here, and how many wrong passwords go there for them.
    private async Task<(LdapTestConnection Connection, DirectoryPerson Person)> ConnectAsync(FakeDirectory directory, int most)
    {
        var connection = await factory.ConnectDirectoryAsync(
            await factory.CreateTenantAsync(), directory, input => input with { Ldap = input.Ldap! with { MaxWrongPasswords = most } });
        var person = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        return (connection, person);
    }

    private WebApplicationFactory<Program> ServerWith(MovedClock clock) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));

    private async Task<string> LastErrorAsync(LdapTestConnection connection) =>
        AuditService.DataOf((await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed)).MaxBy(e => e.OccurredAt)!)["error"];
}
