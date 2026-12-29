using System.Net;
using System.Net.Sockets;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;
using AuthServer.Testing;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthServer.Tests;

/// <summary>
/// ADR-0035 and ADR-0036: which directory a password goes to, what the directory's answers are worth, and what counts as an attempt there. The
/// pages, and the count in the database, have integration tests.
/// </summary>
public sealed class LdapProviderTests
{
    private const string Mail = "ada@contoso.test";
    private const string Moved = "the moved account's password";

    private readonly CurrentContoso _tenant = new();
    private readonly FakeConnections _store = new() { Secret = FakeDirectory.AccountPassword };
    private readonly Attempts _attempts = new();
    private readonly LdapSettings _settings = new();

    private LdapProvider Provider => ProviderWith(TimeProvider.System);

    private LdapProvider ProviderWith(TimeProvider clock) => new(
        _store, _attempts, _tenant, Options.Create(_settings), clock, NullLogger<LdapProvider>.Instance);

    // A page reads the connection, then waits its turn (ADR-0023): minutes, if others from its address keep the queue full.
    [Fact]
    public async Task A_sign_in_that_waited_goes_to_the_server_of_now_with_the_password_of_now()
    {
        await using var before = new FakeDirectory();
        await using var after = new FakeDirectory();
        var ada = after.Add(Mail);
        var connection = Connect(before);
        var shown = connection.ToDetails();
        _settings.Allowed = [.. _settings.Allowed, new AllowedDirectory("contoso", FakeDirectory.Host, after.Port)];
        (connection.Port, connection.ClientId, _store.Secret) = (after.Port, "cn=moved,dc=contoso,dc=test", Moved);

        var (result, current) = await Provider.AskAsync(shown, Mail, ada.Password);

        // The fake doesn't know the moved account, so it's refused: what matters is who was asked, and with what.
        Assert.Equal(UpstreamOutcome.Unreachable, result.Outcome);
        Assert.Equal(after.Port, current.Ldap!.Port);
        Assert.Equal(0, before.Connections);
        Assert.Equal([("cn=moved,dc=contoso,dc=test", Moved)], after.Binds);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_connection_turned_off_or_deleted_while_a_sign_in_waited_calls_nobody(bool deleted)
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        var connection = Connect(directory);
        var shown = connection.ToDetails();
        if (deleted)
            _store.All.Clear();
        else
            connection.Enabled = false;

        var (result, _) = await Provider.AskAsync(shown, Mail, ada.Password);

        Assert.Equal(UpstreamOutcome.Unreachable, result.Outcome);
        Assert.Equal(0, directory.Connections);
        // "Test" is for one that isn't on yet, too.
        Assert.Equal(deleted ? LdapStep.Off : LdapStep.Done, (await Provider.TestAsync(shown)).Step);
    }

    // What comes after a right password follows the rules of now: nobody is created by a connection that no longer does.
    [Fact]
    public async Task The_answer_comes_with_the_connection_s_rules_of_now()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        var connection = Connect(directory);
        var shown = connection.ToDetails() with { CreateUsers = true };

        var (result, current) = await Provider.AskAsync(shown, Mail, ada.Password);

        Assert.Equal(UpstreamOutcome.Accepted, result.Outcome);
        Assert.False(current.CreateUsers);
    }

    [Fact]
    public async Task One_person_among_more_than_the_directory_gives_is_nobody()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        // "Size limit exceeded", from a directory that gives this account one entry at most.
        directory.Spoil = (operation, number, answer) =>
            operation == 3 ? [.. FakeDirectory.Entry(number, ada), .. FakeDirectory.Result(number, 5, 4)] : answer;

        var (result, _) = await Provider.AskAsync(Connect(directory).ToDetails(), Mail, ada.Password);

        Assert.Equal((UpstreamOutcome.Refused, LdapProvider.NotFound), (result.Outcome, result.Error));
        Assert.Empty(directory.PasswordsFor(ada));
    }

    // The directory's own 30 minutes start when it has the password, up to 10 seconds after it's counted here.
    [Fact]
    public async Task An_attempt_counts_from_the_latest_moment_that_the_directory_may_have_it()
    {
        await using var directory = new FakeDirectory();
        directory.Add(Mail);
        var started = DateTimeOffset.UtcNow;

        await Provider.AskAsync(Connect(directory).ToDetails(), Mail, "wrong");

        Assert.InRange(_attempts.LastAt, started + LdapProvider.Patience, DateTimeOffset.UtcNow + LdapProvider.Patience);
        // Until 30 minutes have passed since then.
        Assert.Equal(LdapProvider.CountedFor + LdapProvider.Patience, _attempts.LastAt - _attempts.EndedAt);
    }

    // It has the password by then, and may count it a second later: with those given back, a slow directory would get any number of them.
    [Fact]
    public async Task A_password_that_the_directory_doesn_t_answer_in_time_counts()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        var connection = Connect(directory);
        connection.MaxWrongPasswords = 3;
        var clock = new HeldClock();
        var late = new TaskCompletionSource();
        directory.OnBindAsync = name =>
        {
            if (name != ada.Name)
                return Task.CompletedTask;
            clock.RunOut();
            return late.Task;
        };

        for (var i = 0; i < 3; i++)
            Assert.Equal(UpstreamOutcome.Unreachable, (await ProviderWith(clock).AskAsync(connection.ToDetails(), Mail, "wrong")).Result.Outcome);
        var (result, _) = await ProviderWith(clock).AskAsync(connection.ToDetails(), Mail, ada.Password);

        Assert.Equal((UpstreamOutcome.Refused, LdapProvider.TooManyWrong), (result.Outcome, result.Error));
        Assert.Equal(["wrong", "wrong", "wrong"], directory.PasswordsFor(ada));
        late.SetResult();
    }

    [Theory]
    [InlineData(51)]
    [InlineData(52)]
    public async Task A_password_that_the_directory_says_it_didn_t_check_doesn_t_count(int code)
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        var connection = Connect(directory);
        await Provider.AskAsync(connection.ToDetails(), Mail, "wrong");

        // To the person's bind, then to the service account's.
        foreach (var busy in new[] { 3, 1 })
        {
            directory.Spoil = (_, number, answer) => number == busy ? FakeDirectory.Result(number, 1, code) : answer;
            Assert.Equal(UpstreamOutcome.Unreachable, (await Provider.AskAsync(connection.ToDetails(), Mail, "wrong")).Result.Outcome);
        }

        Assert.Equal((LdapStep.Network, code), await Provider.TestAsync(connection.ToDetails()));
        Assert.Equal((1, 0), (_attempts.Of(ada.Id.ToString()), _attempts.Of(DirectoryAttempt.ServiceAccount)));
    }

    // Nothing of theirs was sent.
    [Fact]
    public async Task What_fails_before_the_person_s_password_doesn_t_count_for_them()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        var connection = Connect(directory);

        directory.Spoil = (operation, _, answer) => operation == 3 ? null : answer;
        await Provider.AskAsync(connection.ToDetails(), Mail, ada.Password);
        directory.Spoil = null;
        directory.ExpectedAccountPassword = "changed there";
        await Provider.AskAsync(connection.ToDetails(), Mail, ada.Password);

        Assert.Empty(directory.PasswordsFor(ada));
        Assert.Equal(0, _attempts.Of(ada.Id.ToString()));
    }

    // Counted before it's sent, as a person's, the service account's right password would keep a busy morning's sign-ins out.
    [Fact]
    public async Task Sign_ins_at_once_don_t_wait_for_the_service_account_s_count_while_all_is_well()
    {
        await using var directory = new FakeDirectory();
        var connection = Connect(directory);
        connection.MaxWrongPasswords = 1;
        var people = Enumerable.Range(0, 12).Select(i => directory.Add($"person{i}@contoso.test")).ToList();
        var all = new TaskCompletionSource();
        directory.OnAccountBindAsync = () =>
        {
            if (directory.AccountPasswords.Count == people.Count)
                all.TrySetResult();
            return all.Task;
        };

        var answers = await Task.WhenAll(people.Select(person => Provider.AskAsync(connection.ToDetails(), person.Mail[0], person.Password)));

        Assert.All(answers, answer => Assert.Equal(UpstreamOutcome.Accepted, answer.Result.Outcome));
        Assert.Equal(0, _attempts.Of(DirectoryAttempt.ServiceAccount));
    }

    // They were on their way when an administrator typed the new password: it isn't the one that the directory refused.
    [Fact]
    public async Task Late_refusals_of_an_old_password_don_t_count_against_the_new_one()
    {
        await using var directory = new FakeDirectory { ExpectedAccountPassword = Moved };
        var ada = directory.Add(Mail);
        var connection = Connect(directory);
        var answers = new TaskCompletionSource();
        directory.OnAccountBindAsync = () => answers.Task;

        var sending = Enumerable.Range(0, 5).Select(_ => Provider.AskAsync(connection.ToDetails(), Mail, ada.Password)).ToList();
        while (directory.AccountPasswords.Count < 5)
            await Task.Delay(10, TestContext.Current.CancellationToken);
        _store.Secret = Moved;
        answers.SetResult();
        await Task.WhenAll(sending);

        Assert.Equal(0, _attempts.Of(DirectoryAttempt.ServiceAccount));
        Assert.Equal(UpstreamOutcome.Accepted, (await Provider.AskAsync(connection.ToDetails(), Mail, ada.Password)).Result.Outcome);
    }

    // Else the old one would be sent once more, as if nothing had been refused.
    [Fact]
    public async Task A_password_typed_while_a_sign_in_starts_is_the_one_it_sends()
    {
        await using var directory = new FakeDirectory { ExpectedAccountPassword = Moved };
        var connection = Connect(directory);
        await Provider.TestAsync(connection.ToDetails());
        _attempts.AfterFind = () =>
        {
            _store.Secret = Moved;
            _attempts.Clear(DirectoryAttempt.ServiceAccount);
        };

        Assert.Equal((LdapStep.Done, null), await Provider.TestAsync(connection.ToDetails()));
        Assert.Equal([FakeDirectory.AccountPassword, Moved], directory.AccountPasswords);
    }

    [Fact]
    public async Task What_was_refused_while_a_sign_in_was_connecting_stops_it_too()
    {
        await using var directory = new FakeDirectory();
        var connection = Connect(directory);
        _attempts.AfterFind = () => _attempts.Set(DirectoryAttempt.ServiceAccount, connection.MaxWrongPasswords!.Value);

        Assert.Equal((LdapStep.AccountStopped, null), await Provider.TestAsync(connection.ToDetails()));
        Assert.Equal(1, directory.Connections);
        Assert.Empty(directory.Binds);
    }

    // A server that is down, or busy, costs the service account nothing, even while its password is in doubt.
    [Fact]
    public async Task What_the_directory_didn_t_check_doesn_t_count_for_the_service_account()
    {
        await using var directory = new FakeDirectory { ExpectedAccountPassword = "changed there" };
        var connection = Connect(directory);
        await Provider.TestAsync(connection.ToDetails());

        directory.Spoil = (_, number, _) => FakeDirectory.Result(number, 1, 51);
        for (var i = 0; i < 6; i++)
            Assert.Equal((LdapStep.Network, 51), await Provider.TestAsync(connection.ToDetails()));
        connection.Certificates = null;
        for (var i = 0; i < 6; i++)
            Assert.Equal((LdapStep.Certificate, null), await Provider.TestAsync(connection.ToDetails()));

        Assert.Equal(1, _attempts.Of(DirectoryAttempt.ServiceAccount));
    }

    // No version of TLS in common, for instance: the certificate has nothing to do with it.
    [Fact]
    public async Task The_test_tells_a_refused_certificate_from_a_failed_handshake()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var refusing = RefuseAsync(listener);
        var connection = Connect(((IPEndPoint)listener.LocalEndpoint).Port);

        Assert.Equal((LdapStep.Network, null), await Provider.TestAsync(connection.ToDetails()));
        await refusing;

        await using var directory = new FakeDirectory();
        var stranger = Connect(directory);
        stranger.Certificates = null;
        Assert.Equal((LdapStep.Certificate, null), await Provider.TestAsync(stranger.ToDetails()));
    }

    // TLS's own "handshake failure".
    private static async Task RefuseAsync(TcpListener listener)
    {
        using var client = await listener.AcceptTcpClientAsync(TestContext.Current.CancellationToken);
        await client.GetStream().ReadAtLeastAsync(new byte[64], 64, cancellationToken: TestContext.Current.CancellationToken);
        await client.GetStream().WriteAsync(new byte[] { 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 }, TestContext.Current.CancellationToken);
    }

    private Connection Connect(FakeDirectory directory) => Connect(directory.Port);

    // As stored: the test changes it as an administrator would.
    private Connection Connect(int port)
    {
        _settings.Allowed = [.. _settings.Allowed, new AllowedDirectory("contoso", FakeDirectory.Host, port)];
        var connection = new Connection
        {
            Kind = ConnectionKind.Ldap,
            Name = "Contoso",
            Enabled = true,
            ClientId = FakeDirectory.AccountName,
            Host = FakeDirectory.Host,
            Port = port,
            BaseDn = FakeDirectory.BaseDn,
            DirectoryType = LdapDirectoryType.ActiveDirectory,
            MaxWrongPasswords = 5,
            Certificates = [Convert.ToBase64String(FakeDirectory.Authority.RawData)],
        };
        connection.Domains.Add(new ConnectionDomain { ConnectionId = connection.Id, Domain = "contoso.test" });
        _store.All.Add(connection);
        return connection;
    }

    // The database's rules, for one connection.
    private sealed class Attempts : IDirectoryAttemptStore
    {
        private readonly Lock _lock = new();
        private readonly Dictionary<string, (int Count, DateTimeOffset LastAt)> _counts = [];

        public DateTimeOffset LastAt { get; private set; }

        public DateTimeOffset EndedAt { get; private set; }

        /// <summary>What someone else does once the first count was read.</summary>
        public Action? AfterFind { get; set; }

        public void Set(string subject, int count)
        {
            lock (_lock)
                _counts[subject] = (count, DateTimeOffset.UtcNow);
        }

        public void Clear(string subject)
        {
            lock (_lock)
                _counts.Remove(subject);
        }

        public int Of(string subject)
        {
            lock (_lock)
                return _counts.GetValueOrDefault(subject).Count;
        }

        public Task<DirectoryAttempt?> FindAsync(Guid connectionId, string subject, CancellationToken cancellationToken = default)
        {
            DirectoryAttempt? found;
            lock (_lock)
            {
                found = _counts.TryGetValue(subject, out var row)
                    ? new DirectoryAttempt { ConnectionId = connectionId, Subject = subject, Count = row.Count, LastAt = row.LastAt }
                    : null;
            }

            var then = AfterFind;
            AfterFind = null;
            then?.Invoke();
            return Task.FromResult(found);
        }

        public Task<int?> TakeAsync(
            Guid connectionId, string subject, int most, DateTimeOffset lastAt, DateTimeOffset endedAt, CancellationToken cancellationToken = default)
        {
            lock (_lock)
            {
                (LastAt, EndedAt) = (lastAt, endedAt);
                var count = _counts.TryGetValue(subject, out var row) && row.LastAt > endedAt ? row.Count : 0;
                if (count >= most)
                    return Task.FromResult<int?>(null);
                _counts[subject] = (count + 1, lastAt);
                return Task.FromResult<int?>(count + 1);
            }
        }

        public Task GiveBackAsync(Guid connectionId, string subject, int count, CancellationToken cancellationToken = default)
        {
            lock (_lock)
            {
                if (_counts.TryGetValue(subject, out var row) && row.Count > count)
                    _counts[subject] = (row.Count - count, row.LastAt);
                else
                    _counts.Remove(subject);
                return Task.CompletedTask;
            }
        }
    }

    // A sign-in's 10 seconds are over when the test says so.
    private sealed class HeldClock : TimeProvider
    {
        private Action? _runOut;

        public void RunOut() => _runOut!();

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            _runOut = () => callback(state);
            return new Held();
        }

        private sealed class Held : ITimer
        {
            public bool Change(TimeSpan dueTime, TimeSpan period) => true;

            public void Dispose()
            {
            }

            public ValueTask DisposeAsync() => ValueTask.CompletedTask;
        }
    }
}
