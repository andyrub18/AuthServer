using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace AuthServer.Testing;

/// <summary>Someone in a <see cref="FakeDirectory"/>.</summary>
/// <param name="Name">Their full name there (DN).</param>
public sealed record DirectoryPerson(string Name, string Password, params IReadOnlyList<string> Mail)
{
    public Guid Id { get; init; } = Guid.NewGuid();

    /// <summary>Active Directory's user name, when it's written as an address.</summary>
    public string? UserPrincipalName { get; init; }

    public string? FirstName { get; init; }

    public string? LastName { get; init; }

    /// <summary>Without the attributes that hold a lasting id: a service account that can't read them.</summary>
    public bool NoId { get; init; }

    /// <summary>What Active Directory writes about them, "data 533" for instance, whatever the password is.</summary>
    public string? RefusedWith { get; set; }

    /// <summary>The result code with it.</summary>
    public int RefusalCode { get; init; } = 49;
}

/// <summary>What a client asked of a <see cref="FakeDirectory"/>.</summary>
public sealed record DirectorySearch(string BaseDn, IReadOnlyList<string> AnyOf, string Value, IReadOnlyList<string> Attributes);

/// <summary>
/// A directory that speaks LDAP over TLS on this machine (ADR-0035), with a certificate authority of its own. It keeps what it was sent. A
/// test spoils its answers through <see cref="Spoil"/>, or makes it wait through <see cref="OnBindAsync"/>.
/// </summary>
/// <param name="certificate">Its certificate; one for "localhost" from <see cref="Authority"/> by default.</param>
public sealed class FakeDirectory : IAsyncDisposable
{
    public const string BaseDn = "ou=staff,dc=contoso,dc=test";
    public const string AccountName = "cn=authserver,ou=services,dc=contoso,dc=test";
    public const string AccountPassword = " a service account's own password ";
    public const string Host = "localhost";

    private const int NoSuchObject = 32;
    private const int InvalidCredentials = 49;

    /// <summary>Shared by the directories of a test run: making a key takes time.</summary>
    public static X509Certificate2 Authority { get; } = MakeAuthority("Contoso Root");

    private static readonly X509Certificate2 OwnCertificate = Issue(Authority, Host);

    private readonly CancellationTokenSource _stop = new();
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly X509Certificate2 _certificate;
    private readonly ConcurrentQueue<DirectoryPerson> _people = new();
    private readonly Task _serving;
    private int _connections;

    public FakeDirectory(X509Certificate2? certificate = null)
    {
        _certificate = certificate ?? OwnCertificate;
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _serving = ServeAsync();
    }

    public int Port { get; }

    /// <summary>How many times anyone connected.</summary>
    public int Connections => _connections;

    /// <summary>Every name and password it was given, in order.</summary>
    public ConcurrentQueue<(string Name, string Password)> Binds { get; } = new();

    public ConcurrentQueue<DirectorySearch> Searches { get; } = new();

    /// <summary>What it couldn't read or answer.</summary>
    public ConcurrentQueue<Exception> Failures { get; } = new();

    /// <summary>How many connections ended with LDAP's goodbye.</summary>
    public int Goodbyes;

    /// <summary>The service account's password there now: someone may have changed it since the connection was made.</summary>
    public string ExpectedAccountPassword { get; set; } = AccountPassword;

    /// <summary>The passwords sent for the service account.</summary>
    public IReadOnlyList<string> AccountPasswords => [.. Binds.Where(bind => bind.Name == AccountName).Select(bind => bind.Password)];

    /// <summary>Runs before it answers a password, right or wrong. Not for the service account's.</summary>
    public Func<string, Task>? OnBindAsync { get; set; }

    /// <summary>As <see cref="OnBindAsync"/>, for the service account's password alone.</summary>
    public Func<Task>? OnAccountBindAsync { get; set; }

    /// <summary>
    /// The bytes it sends instead of its answer to an operation (0 is a bind, 3 a search), given the request's number and the answer; null
    /// to send nothing and hang up. A stream that never ends is <see cref="Flood"/>.
    /// </summary>
    public Func<int, int, byte[], byte[]?>? Spoil { get; set; }

    /// <summary>Written over and over after an answer, until the client goes.</summary>
    public byte[]? Flood { get; set; }

    /// <summary>The passwords sent for someone, whoever sent them.</summary>
    public IReadOnlyList<string> PasswordsFor(DirectoryPerson person) => [.. Binds.Where(bind => bind.Name == person.Name).Select(bind => bind.Password)];

    public DirectoryPerson Add(DirectoryPerson person)
    {
        _people.Enqueue(person);
        return person;
    }

    /// <summary>Someone with one address, whose name there says nothing of it.</summary>
    public DirectoryPerson Add(string mail, string password = "their work password") => Add(Person(mail, password));

    public static DirectoryPerson Person(string mail, string password = "their work password") => new($"uid={Guid.NewGuid():N},{BaseDn}", password, mail);

    public static X509Certificate2 MakeAuthority(string name, bool curve = false)
    {
        using var rsa = curve ? null : RSA.Create(2048);
        using var ec = curve ? ECDsa.Create(ECCurve.NamedCurves.nistP256) : null;
        var request = rsa is not null
            ? new CertificateRequest($"CN={name}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest($"CN={name}", ec!, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(certificateAuthority: true, false, 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, critical: true));
        return request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(400));
    }

    /// <param name="daysLeft">Before it ends; 0 for one that just has.</param>
    /// <param name="fetchFrom">An address where a client may fetch the authority from, as real certificates have.</param>
    public static X509Certificate2 Issue(X509Certificate2 authority, string name, int daysLeft = 200, string? fetchFrom = null, string usage = "1.3.6.1.5.5.7.3.1")
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest($"CN={name}", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        if (IPAddress.TryParse(name, out var address))
            names.AddIpAddress(address);
        else
            names.AddDnsName(name);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], critical: false));
        if (fetchFrom is not null)
            request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [fetchFrom]));
        using var rsa = authority.GetRSAPrivateKey();
        using var ec = authority.GetECDsaPrivateKey();
        var signer = rsa is not null ? X509SignatureGenerator.CreateForRSA(rsa, RSASignaturePadding.Pkcs1) : X509SignatureGenerator.CreateForECDsa(ec!);
        using var issued = request.Create(
            authority.SubjectName, signer, DateTimeOffset.UtcNow.AddHours(-23), DateTimeOffset.UtcNow.AddDays(daysLeft), Guid.NewGuid().ToByteArray());
        return issued.CopyWithPrivateKey(key);
    }

    private async Task ServeAsync()
    {
        try
        {
            while (true)
                _ = TalkAsync(await _listener.AcceptTcpClientAsync(_stop.Token));
        }
        // The last: stopped between two clients, it isn't listening when it asks for the next.
        catch (Exception exception) when (exception is OperationCanceledException or SocketException or ObjectDisposedException or InvalidOperationException)
        {
            // Stopped.
        }
    }

    private async Task TalkAsync(TcpClient client)
    {
        Interlocked.Increment(ref _connections);
        using var _ = client;
        try
        {
            await using var stream = new SslStream(client.GetStream());
            // Offline: this side must not fetch what its certificate names, which a test looks for on the other side.
            await stream.AuthenticateAsServerAsync(
                new SslServerAuthenticationOptions { ServerCertificateContext = SslStreamCertificateContext.Create(_certificate, null, offline: true) }, _stop.Token);
            while (await ReadAsync(stream) is { } message)
            {
                message.TryReadInt32(out var number);
                var operation = message.PeekTag().TagValue;
                if (operation == 2)
                {
                    Interlocked.Increment(ref Goodbyes);
                    return;
                }

                var answer = operation == 0 ? await AnswerBindAsync(number, message) : AnswerSearch(number, message);
                if ((Spoil is null ? answer : Spoil(operation, number, answer)) is not { } bytes)
                    return;
                await stream.WriteAsync(bytes, _stop.Token);
                while (Flood is { } flood)
                    await stream.WriteAsync(flood, _stop.Token);
            }
        }
        catch (Exception exception) when (exception is IOException or OperationCanceledException or System.Security.Authentication.AuthenticationException)
        {
            // The client went.
        }
        catch (Exception exception)
        {
            // A mistake in here, not in what is tested.
            Failures.Enqueue(exception);
        }
    }

    private async Task<byte[]> AnswerBindAsync(int number, AsnReader message)
    {
        var bind = message.ReadSequence(new Asn1Tag(TagClass.Application, 0, true));
        bind.TryReadInt32(out var _);
        var name = Encoding.UTF8.GetString(bind.ReadOctetString());
        var password = Encoding.UTF8.GetString(bind.ReadOctetString(new Asn1Tag(TagClass.ContextSpecific, 0)));
        Binds.Enqueue((name, password));
        if (name == AccountName)
        {
            if (OnAccountBindAsync is { } hold)
                await hold();
            return Result(number, 1, password == ExpectedAccountPassword ? 0 : InvalidCredentials);
        }

        if (OnBindAsync is { } wait)
            await wait(name);

        // As real ones do: an empty password isn't checked, and the answer is "success".
        var person = _people.FirstOrDefault(candidate => candidate.Name == name);
        if (password.Length == 0)
            return Result(number, 1, 0);
        if (person?.RefusedWith is { } text)
            return Result(number, 1, person.RefusalCode, text);
        return person is not null && person.Password == password
            ? Result(number, 1, 0)
            : Result(number, 1, InvalidCredentials, "80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 52e, v3839");
    }

    private byte[] AnswerSearch(int number, AsnReader message)
    {
        var search = message.ReadSequence(new Asn1Tag(TagClass.Application, 3, true));
        var baseDn = Encoding.UTF8.GetString(search.ReadOctetString());
        search.ReadEncodedValue();
        search.ReadEncodedValue();
        search.TryReadInt32(out var most);
        search.ReadEncodedValue();
        search.ReadBoolean();
        var (names, value) = (new List<string>(), string.Empty);
        for (var filter = search.ReadSetOf(skipSortOrderValidation: true, new Asn1Tag(TagClass.ContextSpecific, 1, true)); filter.HasData;)
        {
            var equal = filter.ReadSequence(new Asn1Tag(TagClass.ContextSpecific, 3, true));
            names.Add(Encoding.UTF8.GetString(equal.ReadOctetString()));
            value = Encoding.UTF8.GetString(equal.ReadOctetString());
        }

        var attributes = new List<string>();
        for (var list = search.ReadSequence(); list.HasData;)
            attributes.Add(Encoding.UTF8.GetString(list.ReadOctetString()));
        Searches.Enqueue(new DirectorySearch(baseDn, names, value, attributes));

        if (baseDn != BaseDn)
            return Result(number, 5, NoSuchObject, $"0000208D: NameErr: no such object, best match of: '{baseDn}'");

        var found = _people.Where(person =>
            (names.Contains("mail") && person.Mail.Contains(value, StringComparer.OrdinalIgnoreCase))
            || (names.Contains("userPrincipalName") && string.Equals(person.UserPrincipalName, value, StringComparison.OrdinalIgnoreCase))).ToList();
        return
        [
            .. found.Take(most).SelectMany(person => Entry(number, person)),
            // Active Directory's own reference to another server, in a search from the top of a domain.
            .. Message(number, writer =>
            {
                using (writer.PushSequence(new Asn1Tag(TagClass.Application, 19, true)))
                    writer.WriteOctetString("ldaps://elsewhere.contoso.test/dc=contoso,dc=test"u8);
            }),
            .. Result(number, 5, found.Count > most ? 4 : 0),
        ];
    }

    /// <summary>What it says of someone.</summary>
    public static byte[] Entry(int number, DirectoryPerson person)
    {
        List<(string Name, byte[][] Values)> attributes = [("MAIL", [.. person.Mail.Select(Encoding.UTF8.GetBytes)])];
        if (!person.NoId)
            attributes.AddRange([("objectGUID", [person.Id.ToByteArray()]), ("entryUUID", [Encoding.UTF8.GetBytes(person.Id.ToString())])]);
        if (person.FirstName is not null)
            attributes.Add(("givenName", [Encoding.UTF8.GetBytes(person.FirstName)]));
        if (person.LastName is not null)
            attributes.Add(("sn", [Encoding.UTF8.GetBytes(person.LastName)]));

        return Message(number, writer =>
        {
            using (writer.PushSequence(new Asn1Tag(TagClass.Application, 4, true)))
            {
                writer.WriteOctetString(Encoding.UTF8.GetBytes(person.Name));
                using (writer.PushSequence())
                {
                    foreach (var (name, values) in attributes)
                    {
                        using (writer.PushSequence())
                        {
                            writer.WriteOctetString(Encoding.UTF8.GetBytes(name));
                            using (writer.PushSetOf())
                            {
                                foreach (var value in values)
                                    writer.WriteOctetString(value);
                            }
                        }
                    }
                }
            }
        });
    }

    /// <param name="operation">1 for a bind's result, 5 for a search's.</param>
    public static byte[] Result(int number, int operation, int code, string text = "") => Message(number, writer =>
    {
        using (writer.PushSequence(new Asn1Tag(TagClass.Application, operation, true)))
        {
            writer.WriteEnumeratedValue((ResultCode)code);
            writer.WriteOctetString([]);
            writer.WriteOctetString(Encoding.UTF8.GetBytes(text));
        }
    });

    public static byte[] Message(int number, Action<AsnWriter> write)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(number);
            write(writer);
        }

        return writer.Encode();
    }

    // Any number: the enum is only there for the writer.
    private enum ResultCode;

    private async Task<AsnReader?> ReadAsync(SslStream stream)
    {
        var start = new byte[2];
        if (await stream.ReadAtLeastAsync(start, 2, throwOnEndOfStream: false, _stop.Token) < 2)
            return null;
        var extra = new byte[start[1] >= 0x80 ? start[1] & 0x7f : 0];
        await stream.ReadExactlyAsync(extra, _stop.Token);
        var rest = new byte[extra.Length == 0 ? start[1] : extra.Aggregate(0, (length, part) => (length << 8) | part)];
        await stream.ReadExactlyAsync(rest, _stop.Token);
        return new AsnReader((byte[])[.. start, .. extra, .. rest], AsnEncodingRules.BER).ReadSequence();
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        _listener.Stop();
        await _serving;
        _listener.Dispose();
        _stop.Dispose();
        if (!Failures.IsEmpty)
            throw new AggregateException(Failures);
    }
}
