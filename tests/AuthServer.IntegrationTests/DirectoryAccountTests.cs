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
/// ADR-0036: each sign-in starts with the connection's service account, and anyone can start one. Once its password no longer is the
/// directory's, a stranger could keep that account locked there: AuthServer stops at the connection's number, as for a person.
/// </summary>
public sealed class DirectoryAccountTests(AuthServerFactory factory)
{
    private const string Changed = "changed in the directory";
    private const string TooOften = "The directory refused the service account too often. Type its password again, or wait.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_service_account_refused_too_often_isn_t_sent_again_until_30_minutes_after_the_last_refusal()
    {
        await using var directory = new FakeDirectory { ExpectedAccountPassword = Changed };
        var (connection, person) = await ConnectAsync(directory, most: 3);
        var clock = new MovedClock();
        await using var later = ServerWith(clock);
        using var administrator = AuthServerFactory.CreateBrowser(later);
        await administrator.SignInAsync(connection.Tenant, (await factory.CreateUserAsync(connection.Tenant, isAdministrator: true)).Email!, TestData.Password);
        Task<string> TestAsync() => PressTestAsync(administrator, connection);

        // By people who aren't there, and by the button.
        for (var i = 0; i < 2; i++)
            await AssertUnreachableAsync(later, connection, connection.NewEmail("nobody"));
        Assert.Contains("refused the service account (result code 49)", await TestAsync());

        foreach (var minutes in new[] { 0, 15, 29 })
        {
            clock.Ahead = TimeSpan.FromMinutes(minutes);
            await AssertUnreachableAsync(later, connection, person.Mail[0]);
            Assert.Contains(TooOften, await TestAsync());
        }

        // It isn't even called.
        Assert.Equal(3, directory.Connections);
        Assert.Equal(3, directory.AccountPasswords.Count);
        var events = await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal("unreachable", AuditService.DataOf(Assert.Single(events))["error"]);

        // Put right there, and not here: the refusals in between didn't make it last longer.
        directory.ExpectedAccountPassword = FakeDirectory.AccountPassword;
        clock.Ahead = TimeSpan.FromMinutes(31);
        using var browser = AuthServerFactory.CreateBrowser(later);
        await browser.SignInWithDirectoryAsync(connection, person);
        Assert.Equal(0, await factory.AttemptsAsync(connection, DirectoryAttempt.ServiceAccount));
    }

    // One refusal puts the password in doubt until one is accepted, however long ago it was: else each half hour would start with as many as
    // someone can send at once.
    [Theory]
    [InlineData(0, 2)]
    [InlineData(31, 3)]
    public async Task Once_refused_it_is_counted_before_it_is_sent_even_by_two_servers(int minutesLater, int most)
    {
        await using var directory = new FakeDirectory { ExpectedAccountPassword = Changed };
        var (connection, person) = await ConnectAsync(directory, most: 3);
        await AssertUnreachableAsync(factory, connection, person.Mail[0]);
        var clock = new MovedClock { Ahead = TimeSpan.FromMinutes(minutesLater) };
        await using var first = ServerWith(clock);
        await using var second = ServerWith(clock);
        // Someone else's attempt forgets the counts that ended, and not this one.
        await factory.UseAsync<IDirectoryAttemptStore, int?>(connection.Tenant, attempts => attempts.TakeAsync(
            connection.Id, Guid.NewGuid().ToString(), 5, clock.GetUtcNow(), clock.GetUtcNow() - TimeSpan.FromMinutes(30), Cancellation));
        var answers = new TaskCompletionSource();
        directory.OnAccountBindAsync = () => answers.Task;

        var sending = Enumerable.Range(0, 10)
            .Select(i => AssertUnreachableAsync(i % 2 == 0 ? first : second, connection, connection.NewEmail("nobody"))).ToList();
        await TestData.EventuallyAsync(() => Task.FromResult(sending.Count(task => task.IsCompleted) == 10 - most && directory.AccountPasswords.Count == 1 + most));
        answers.SetResult();
        await Task.WhenAll(sending);

        Assert.Equal(1 + most, directory.AccountPasswords.Count);
        Assert.Equal(3, await factory.AttemptsAsync(connection, DirectoryAttempt.ServiceAccount));
    }

    [Fact]
    public async Task Another_password_or_name_for_the_account_starts_again_and_nothing_else_does()
    {
        await using var directory = new FakeDirectory { ExpectedAccountPassword = Changed };
        var (connection, person) = await ConnectAsync(directory, most: 1);
        using var administrator = factory.CreateBrowser();
        await administrator.SignInAsync(connection.Tenant, (await factory.CreateUserAsync(connection.Tenant, isAdministrator: true)).Email!, TestData.Password);
        using var browser = factory.CreateBrowser();
        await AssertUnreachableAsync(factory, connection, person.Mail[0]);

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(
            "Renamed", CreateUsers: true, Ldap: new LdapChanges(FakeDirectory.Host, directory.Port, FakeDirectory.AccountName)));
        await AssertUnreachableAsync(factory, connection, person.Mail[0]);
        Assert.Equal(1, directory.Connections);

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Ldap: new LdapChanges(AccountPassword: Changed)));
        await browser.SignInWithDirectoryAsync(connection, person);

        // Again, and in the console this time, where the button tells at once.
        directory.ExpectedAccountPassword = "changed once more";
        Assert.Contains("refused the service account (result code 49)", await PressTestAsync(administrator, connection));
        Assert.Contains(TooOften, await PressTestAsync(administrator, connection));
        var saved = await administrator.SubmitFormAsync(connection.Tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}"),
            ("Input.Name", "Contoso"), ("Input.Server", $"{FakeDirectory.Host}:{directory.Port}"), ("Input.AccountName", FakeDirectory.AccountName),
            ("AccountPassword", "changed once more"), ("Input.MaxWrongPasswords", "1"), ("Input.Domains", connection.Domain), ("Input.Enabled", "true"),
            ("Input.Certificates", FakeDirectory.Authority.ExportCertificatePem()), ("YourPassword", TestData.Password));
        Assert.Equal(HttpStatusCode.Redirect, saved.StatusCode);
        Assert.Contains("It works:", await PressTestAsync(administrator, connection));

        // Another account, which this directory doesn't know: it's asked.
        directory.ExpectedAccountPassword = Changed;
        await PressTestAsync(administrator, connection);
        var calls = directory.Connections;
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Ldap: new LdapChanges(AccountName: "cn=other,dc=contoso,dc=test")));
        await PressTestAsync(administrator, connection);
        Assert.Equal(calls + 1, directory.Connections);
    }

    // The two counts have nothing to do with each other.
    [Fact]
    public async Task Someone_s_wrong_passwords_don_t_stop_the_service_account()
    {
        await using var directory = new FakeDirectory();
        var (connection, person) = await ConnectAsync(directory, most: 1);
        var other = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: other.Mail[0]);
        using var browser = factory.CreateBrowser();

        for (var i = 0; i < 3; i++)
            await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], "not their password"));

        await browser.SignInWithDirectoryAsync(connection, other);
    }

    private async Task<(LdapTestConnection Connection, DirectoryPerson Person)> ConnectAsync(FakeDirectory directory, int most)
    {
        var connection = await factory.ConnectDirectoryAsync(
            await factory.CreateTenantAsync(), directory, input => input with { Ldap = input.Ldap! with { MaxWrongPasswords = most } });
        var person = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        return (connection, person);
    }

    private static async Task AssertUnreachableAsync(WebApplicationFactory<Program> server, LdapTestConnection connection, string address)
    {
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.AssertDirectoryRefusedAsync(
            connection, await browser.TypeDirectoryPasswordAsync(connection, address, "their work password"), Ldap.Unreachable);
    }

    private static async Task<string> PressTestAsync(TestBrowser administrator, LdapTestConnection connection)
    {
        var page = connection.Tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}");
        var response = await administrator.PostWithTokenFromAsync(page, page + "?handler=Test");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Cancellation));
    }

    private WebApplicationFactory<Program> ServerWith(MovedClock clock) =>
        factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));
}
