using System.Diagnostics;
using System.Formats.Asn1;
using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Testing;

namespace AuthServer.Tests;

/// <summary>
/// ADR-0035's own LDAP client, against a directory that answers rightly and one that doesn't. A library that was tried ended the whole
/// process on one of these answers: here each one only ends the connection, soon.
/// </summary>
public sealed class LdapConnectionTests
{
    private const string Mail = "ada@contoso.test";

    private static readonly TimeSpan Patience = TimeSpan.FromSeconds(10);

    private static readonly string[] Authority = [Convert.ToBase64String(FakeDirectory.Authority.RawData)];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_password_is_right_or_wrong()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail, "a phrase with an é");
        await using var connection = await ConnectAsync(directory);

        Assert.Equal(49, (await connection.BindAsync(ada.Name, "a phrase with an e", Cancellation)).Code);
        Assert.Equal(0, (await connection.BindAsync(ada.Name, ada.Password, Cancellation)).Code);
        Assert.Equal(["a phrase with an e", ada.Password], directory.PasswordsFor(ada));
    }

    [Fact]
    public async Task An_empty_name_or_password_is_never_sent()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(Mail);
        await using var connection = await ConnectAsync(directory);

        // This directory says yes to an empty password, as RFC 4513 lets it.
        await Assert.ThrowsAsync<ArgumentException>(() => connection.BindAsync(ada.Name, "", Cancellation));
        await Assert.ThrowsAsync<ArgumentException>(() => connection.BindAsync("", ada.Password, Cancellation));
        Assert.Empty(directory.Binds);
    }

    [Fact]
    public async Task A_search_gives_the_people_who_have_the_value()
    {
        await using var directory = new FakeDirectory();
        var ada = directory.Add(FakeDirectory.Person(Mail) with { Mail = [Mail, "a.lovelace@contoso.test"], FirstName = "Ada" });
        directory.Add("grace@contoso.test");
        await using var connection = await ConnectAsync(directory);

        var (result, entries) = await SearchAsync(connection, Mail);

        Assert.Equal(0, result.Code);
        var found = Assert.Single(entries);
        Assert.Equal(ada.Name, found.Name);
        Assert.Equal(2, found.Values("mail").Count);
        Assert.Equal("Ada", found.Text("GIVENNAME"));
        Assert.Null(found.Text("sn"));
        Assert.Equal(ada.Id, new Guid(Assert.Single(found.Values("objectGUID"))));
    }

    [Theory]
    [InlineData("*")]
    [InlineData("*)(objectClass=*")]
    [InlineData("ada@contoso.test)(|(mail=*")]
    [InlineData("\\2a")]
    public async Task What_a_person_types_is_a_value_and_never_a_filter(string typed)
    {
        await using var directory = new FakeDirectory();
        directory.Add(Mail);
        await using var connection = await ConnectAsync(directory);

        var (_, entries) = await SearchAsync(connection, typed);

        Assert.Empty(entries);
        Assert.Equal(typed, Assert.Single(directory.Searches).Value);
    }

    [Fact]
    public async Task It_says_goodbye()
    {
        await using var directory = new FakeDirectory();
        await using (var connection = await ConnectAsync(directory))
            await SearchAsync(connection, Mail);

        for (var waited = 0; waited < 100 && directory.Goodbyes == 0; waited++)
            await Task.Delay(20, Cancellation);
        Assert.Equal(1, directory.Goodbyes);
    }

    [Fact]
    public async Task Only_a_certificate_in_the_server_s_name_from_an_authority_that_counts_is_accepted()
    {
        using var other = FakeDirectory.MakeAuthority("Someone Else");
        using var curve = FakeDirectory.MakeAuthority("Contoso Curve", curve: true);
        // Same name as the right one, another key.
        using var twin = FakeDirectory.MakeAuthority("Contoso Root");

        await AssertRefusedAsync(null);
        await AssertRefusedAsync(null, other);
        await AssertRefusedAsync(null, twin);
        await AssertRefusedAsync(FakeDirectory.Issue(FakeDirectory.Authority, "elsewhere.contoso.test"), FakeDirectory.Authority);
        await AssertRefusedAsync(FakeDirectory.Issue(FakeDirectory.Authority, FakeDirectory.Host, daysLeft: 0), FakeDirectory.Authority);
        // Made to sign in a client, not to be a server.
        await AssertRefusedAsync(FakeDirectory.Issue(FakeDirectory.Authority, FakeDirectory.Host, usage: "1.3.6.1.5.5.7.3.2"), FakeDirectory.Authority);

        await using var directory = new FakeDirectory(FakeDirectory.Issue(curve, FakeDirectory.Host));
        await using var connection = await LdapConnection.ConnectAsync(
            FakeDirectory.Host, directory.Port, [Convert.ToBase64String(other.RawData), Convert.ToBase64String(curve.RawData)], Cancellation);

        async Task AssertRefusedAsync(X509Certificate2? certificate, params X509Certificate2[] authorities)
        {
            await using var refused = new FakeDirectory(certificate);
            await Assert.ThrowsAsync<AuthenticationException>(() => LdapConnection.ConnectAsync(
                FakeDirectory.Host, refused.Port, [.. authorities.Select(authority => Convert.ToBase64String(authority.RawData))], Cancellation));
            Assert.Empty(refused.Binds);
        }
    }

    [Fact]
    public async Task A_server_called_by_its_ip_address_needs_a_certificate_that_has_it()
    {
        const string address = "127.0.0.1";
        await using var named = new FakeDirectory();
        await using var addressed = new FakeDirectory(FakeDirectory.Issue(FakeDirectory.Authority, address));

        await Assert.ThrowsAsync<AuthenticationException>(() => LdapConnection.ConnectAsync(address, named.Port, Authority, Cancellation));
        await using var connection = await LdapConnection.ConnectAsync(address, addressed.Port, Authority, Cancellation);
    }

    [Fact]
    public async Task A_certificate_can_t_make_the_server_call_an_address()
    {
        using var elsewhere = new TcpListener(IPAddress.Loopback, 0);
        elsewhere.Start();
        var address = $"http://localhost:{((IPEndPoint)elsewhere.LocalEndpoint).Port}/authority.cer";
        using var unknown = FakeDirectory.MakeAuthority("Someone Else");
        await using var directory = new FakeDirectory(FakeDirectory.Issue(unknown, FakeDirectory.Host, fetchFrom: address));

        await Assert.ThrowsAsync<AuthenticationException>(() => ConnectAsync(directory));

        Assert.False(elsewhere.Pending());
    }

    public static TheoryData<string> Hostile => [.. Answers.Keys];

    // The bytes that come instead of a search's answer, given the request's number.
    private static readonly Dictionary<string, Func<int, byte[]?>> Answers = new()
    {
        ["1 GB long"] = _ => [0x30, 0x84, 0x40, 0x00, 0x00, 0x00, 0x02, 0x01],
        ["4 GB long"] = _ => [0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x02, 0x01],
        ["just too long"] = number => FakeDirectory.Message(number, writer => writer.WriteOctetString(new byte[LdapConnection.MaxMessageLength])),
        ["a length of five bytes"] = _ => [0x30, 0x85, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01],
        ["no length"] = _ => [0x30, 0x80, 0x02, 0x01, 0x02, 0x00, 0x00],
        ["not a message"] = _ => "HTTP/1.1 400 Bad Request\r\n\r\n"u8.ToArray(),
        ["nothing"] = _ => null,
        ["another request's"] = number => FakeDirectory.Result(number + 1, 5, 0),
        ["an earlier request's"] = number => FakeDirectory.Result(number - 1, 5, 0),
        ["the server's own notice"] = _ => FakeDirectory.Result(0, 24, 52),
        ["a number of 200 bytes"] = _ => [0x30, 0x81, 0xcb, 0x02, 0x81, 0xc8, .. Enumerable.Repeat((byte)0x7f, 200)],
        ["another operation's"] = number => FakeDirectory.Result(number, 1, 0),
        ["three people for two"] = number =>
            [.. Enumerable.Repeat(FakeDirectory.Entry(number, FakeDirectory.Person(Mail)), 3).SelectMany(entry => entry), .. FakeDirectory.Result(number, 5, 0)],
        ["200,000 levels of an entry"] = number => Deep(number, 0x30),
        ["200,000 levels of a text"] = number => Deep(number, 0x24),
        ["200,000 levels without a length"] = number => DeepWithoutLength(number, 0x30),
        ["200,000 levels of a text without a length"] = number => DeepWithoutLength(number, 0x24),
        ["a name that isn't text"] = number => FakeDirectory.Message(number, writer =>
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.Application, 4, true)))
                writer.WriteInteger(1);
        }),
    };

    [Theory]
    [MemberData(nameof(Hostile))]
    public async Task An_answer_that_isn_t_one_ends_the_connection_soon(string answer)
    {
        await using var directory = new FakeDirectory { Spoil = (operation, number, right) => operation == 3 ? Answers[answer](number) : right };
        directory.Add(Mail);
        await using var connection = await ConnectAsync(directory);
        await connection.BindAsync(FakeDirectory.AccountName, FakeDirectory.AccountPassword, Cancellation);
        using var time = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        // Waiting for the rest of what was announced would end with the time.
        var exception = await Assert.ThrowsAnyAsync<Exception>(() => SearchAsync(connection, Mail, time.Token));

        Assert.True(answer == "nothing" ? exception is IOException : exception is LdapProtocolException, exception.ToString());
    }

    [Fact]
    public async Task Answers_that_never_end_do()
    {
        // References to other servers, which are left out, again and again.
        await using var directory = new FakeDirectory
        {
            Flood = FakeDirectory.Message(1, writer =>
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.Application, 19, true)))
                    writer.WriteOctetString("ldaps://elsewhere.contoso.test/"u8);
            }),
            Spoil = (_, _, _) => [],
        };
        await using var connection = await ConnectAsync(directory);

        await Assert.ThrowsAsync<LdapProtocolException>(() => SearchAsync(connection, Mail));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_server_that_says_nothing_or_half_a_message_is_left_in_time(bool half)
    {
        await using var directory = new FakeDirectory { Spoil = (_, number, _) => half ? FakeDirectory.Result(number, 5, 0)[..5] : [] };
        await using var connection = await ConnectAsync(directory);
        using var time = new CancellationTokenSource(TimeSpan.FromMilliseconds(300));
        var waited = Stopwatch.StartNew();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SearchAsync(connection, Mail, time.Token));

        Assert.InRange(waited.Elapsed, TimeSpan.Zero, TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task A_server_without_TLS_gets_nothing()
    {
        using var plain = new TcpListener(IPAddress.Loopback, 0);
        plain.Start();
        var connecting = LdapConnection.ConnectAsync(FakeDirectory.Host, ((IPEndPoint)plain.LocalEndpoint).Port, Authority, Cancellation);
        using var client = await plain.AcceptTcpClientAsync(Cancellation);
        var received = new byte[1];
        await client.GetStream().ReadExactlyAsync(received, Cancellation);
        // LDAP's answer to a bind, as port 389 gives it.
        await client.GetStream().WriteAsync(FakeDirectory.Result(1, 1, 0), Cancellation);
        client.Close();

        var exception = await Assert.ThrowsAnyAsync<Exception>(() => connecting);

        // The start of TLS's own greeting, never LDAP's 0x30.
        Assert.Equal(0x16, received[0]);
        Assert.True(exception is IOException or AuthenticationException, exception.ToString());
    }

    [Fact]
    public void Nothing_of_a_person_is_in_a_text_that_a_log_could_take()
    {
        var entry = new LdapEntry("cn=Ada", new Dictionary<string, IReadOnlyList<byte[]>>());

        Assert.DoesNotContain("Ada", entry.ToString());
        Assert.Equal("49", new LdapResult(49, "for cn=Ada").ToString());
        Assert.DoesNotContain("Ada", new LdapStepException(LdapStep.Account, new LdapResult(49, "for cn=Ada")).ToString());
    }

    private static Task<LdapConnection> ConnectAsync(FakeDirectory directory) =>
        LdapConnection.ConnectAsync(FakeDirectory.Host, directory.Port, Authority, Cancellation);

    private static Task<(LdapResult Result, IReadOnlyList<LdapEntry> Entries)> SearchAsync(
        LdapConnection connection, string value, CancellationToken? cancellation = null) =>
        connection.SearchAsync(FakeDirectory.BaseDn, ["mail"], value, ["objectGUID", "mail", "givenName", "sn"], Patience, cancellation ?? Cancellation);

    // As deep as fits: a value inside a value, each with its length. Small enough to be read, once the message's length is.
    private static byte[] Deep(int number, byte tag)
    {
        var levels = new List<byte[]>();
        var length = 0;
        while (length < LdapConnection.MaxMessageLength - 100)
        {
            byte[] level = length < 0x80 ? [tag, (byte)length] : [tag, 0x83, (byte)(length >> 16), (byte)(length >> 8), (byte)length];
            levels.Add(level);
            length += level.Length;
        }

        levels.Reverse();
        return Entry(number, [.. levels.SelectMany(level => level)]);
    }

    private static byte[] DeepWithoutLength(int number, byte tag)
    {
        const int levels = LdapConnection.MaxMessageLength / 4 - 100;
        return Entry(number, [.. Enumerable.Repeat(new[] { tag, (byte)0x80 }, levels).SelectMany(level => level), .. new byte[levels * 2]]);
    }

    // A person's entry with this in place of their name and all the rest.
    private static byte[] Entry(int number, byte[] content)
    {
        byte[] Wrap(byte tag, byte[] inside) => [tag, 0x83, (byte)(inside.Length >> 16), (byte)(inside.Length >> 8), (byte)inside.Length, .. inside];
        return Wrap(0x30, [0x02, 0x01, (byte)number, .. Wrap(0x64, content)]);
    }
}
