using System.Formats.Asn1;
using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>What came back isn't an answer that this client takes. Its type is what gets logged.</summary>
internal sealed class LdapProtocolException(string message) : Exception(message);

/// <summary>How the directory answered.</summary>
/// <param name="Code">LDAP's own (RFC 4511, appendix A): 0 is success.</param>
/// <param name="Text">The directory's words, which can hold anything: never logged or shown.</param>
internal sealed record LdapResult(int Code, string Text)
{
    public const int Success = 0;
    public const int SizeLimitExceeded = 4;
    public const int InvalidCredentials = 49;
    public const int Busy = 51;
    public const int Unavailable = 52;

    public override string ToString() => Code.ToString(CultureInfo.InvariantCulture);
}

/// <summary>Someone, or something, that the directory found.</summary>
/// <param name="Name">Its full name (DN), which a bind takes.</param>
internal sealed record LdapEntry(string Name, IReadOnlyDictionary<string, IReadOnlyList<byte[]>> Attributes)
{
    /// <summary>The attribute's values; none when the directory didn't give it.</summary>
    public IReadOnlyList<byte[]> Values(string attribute) => Attributes.GetValueOrDefault(attribute) ?? [];

    /// <summary>The attribute's first value, as text.</summary>
    public string? Text(string attribute) => Values(attribute) is [var first, ..] ? Encoding.UTF8.GetString(first) : null;

    /// <summary>Nothing of it: all of it is personal.</summary>
    public override string ToString() => nameof(LdapEntry);
}

/// <summary>
/// One connection to a directory, for one sign-in (ADR-0035). It speaks as little of LDAP (RFC 4511) as a sign-in needs: bind, search and
/// unbind, so it can't change anything there. TLS is .NET's, from the first byte, and so is the reader of LDAP's format.
/// </summary>
/// <remarks>
/// The library that ADR-0035 would have used ends the whole process on one hostile answer. So nothing here trusts the directory: a message
/// is read only once its length is known to be small, one at a time, and one that isn't the answer to the last request ends it all. How long
/// it takes is the caller's token to say. The caller logs, and never what the directory wrote.
/// </remarks>
internal sealed class LdapConnection : IAsyncDisposable
{
    /// <summary>In bytes. A person with the four attributes asked for takes under 1 KB.</summary>
    internal const int MaxMessageLength = 256 * 1024;

    /// <summary>Two are enough to know that there's more than one.</summary>
    internal const int MaxEntries = 2;

    // Active Directory adds a referral or three to a search from the top of a domain.
    private const int MaxMessagesPerSearch = 50;

    private const byte MessageTag = 0x30;

    private static readonly TimeSpan GoodbyeTime = TimeSpan.FromSeconds(1);

    private static readonly Asn1Tag BindRequest = Application(0, isConstructed: true);
    private static readonly Asn1Tag BindResponse = Application(1, isConstructed: true);
    private static readonly Asn1Tag UnbindRequest = Application(2, isConstructed: false);
    private static readonly Asn1Tag SearchRequest = Application(3, isConstructed: true);
    private static readonly Asn1Tag SearchEntry = Application(4, isConstructed: true);
    private static readonly Asn1Tag SearchDone = Application(5, isConstructed: true);
    private static readonly Asn1Tag SearchReference = Application(19, isConstructed: true);

    private static readonly Asn1Tag SimplePassword = new(TagClass.ContextSpecific, 0);
    private static readonly Asn1Tag AnyOf = new(TagClass.ContextSpecific, 1, isConstructed: true);
    private static readonly Asn1Tag EqualTo = new(TagClass.ContextSpecific, 3, isConstructed: true);

    private readonly SslStream _stream;
    private int _lastRequest;
    private bool _isBroken;

    private LdapConnection(SslStream stream) => _stream = stream;

    /// <summary>LDAP over TLS (<c>ldaps</c>): nothing is written before the server's certificate is checked.</summary>
    /// <param name="authorities">In base64: the only authorities that count. None: those that the system trusts.</param>
    /// <exception cref="AuthenticationException">The certificate has another name, has ended, or comes from an authority that doesn't count.</exception>
    /// <exception cref="SocketException">No answer at this address.</exception>
    /// <exception cref="IOException">It answered, and not in TLS.</exception>
    public static async Task<LdapConnection> ConnectAsync(string host, int port, IReadOnlyList<string> authorities, CancellationToken cancellationToken)
    {
        var roots = new X509Certificate2Collection();
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        SslStream? stream = null;
        try
        {
            foreach (var authority in authorities)
                roots.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(authority)));

            // The certificate may name addresses to fetch another from: the server calls only what the operator allowed.
            var policy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true };
            if (roots.Count > 0)
            {
                policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
                policy.CustomTrustStore.AddRange(roots);
            }

            await socket.ConnectAsync(host, port, cancellationToken);
            stream = new SslStream(new NetworkStream(socket, ownsSocket: true));
            await stream.AuthenticateAsClientAsync(
                new SslClientAuthenticationOptions { TargetHost = host, CertificateChainPolicy = policy }, cancellationToken);
            return new LdapConnection(stream);
        }
        catch
        {
            if (stream is not null)
                await stream.DisposeAsync();
            socket.Dispose();
            throw;
        }
        finally
        {
            foreach (var root in roots)
                root.Dispose();
        }
    }

    /// <summary>Gives the directory a name and its password: that's how it checks one.</summary>
    /// <exception cref="ArgumentException">
    /// Either is empty. A directory takes that for a visitor without a name, and may answer "success" for anyone (RFC 4513, 6.3.1).
    /// </exception>
    public async Task<LdapResult> BindAsync(string name, string password, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(name);
        ArgumentException.ThrowIfNullOrEmpty(password);

        await SendAsync(writer =>
        {
            using (writer.PushSequence(BindRequest))
            {
                writer.WriteInteger(3);
                WriteText(writer, name);
                writer.WriteOctetString(Encoding.UTF8.GetBytes(password), SimplePassword);
            }
        }, cancellationToken);

        var (operation, message) = await ReceiveAsync(cancellationToken);
        return operation == BindResponse ? Read(() => ReadResult(message, BindResponse)) : throw Unexpected();
    }

    /// <summary>
    /// Everything under <paramref name="baseDn"/> that has <paramref name="value"/> in one of <paramref name="anyOf"/>, up to
    /// <see cref="MaxEntries"/>. The value goes as it is: there is no filter's text to escape it in.
    /// </summary>
    public async Task<(LdapResult Result, IReadOnlyList<LdapEntry> Entries)> SearchAsync(
        string baseDn, IReadOnlyList<string> anyOf, string value, IReadOnlyList<string> attributes, TimeSpan patience, CancellationToken cancellationToken)
    {
        await SendAsync(writer =>
        {
            using (writer.PushSequence(SearchRequest))
            {
                WriteText(writer, baseDn);
                writer.WriteEnumeratedValue(Scope.WholeSubtree);
                writer.WriteEnumeratedValue(Aliases.NeverFollowed);
                writer.WriteInteger(MaxEntries);
                writer.WriteInteger((int)patience.TotalSeconds);
                writer.WriteBoolean(false);
                using (writer.PushSetOf(AnyOf))
                {
                    foreach (var attribute in anyOf)
                    {
                        using (writer.PushSequence(EqualTo))
                        {
                            WriteText(writer, attribute);
                            WriteText(writer, value);
                        }
                    }
                }

                using (writer.PushSequence())
                {
                    foreach (var attribute in attributes)
                        WriteText(writer, attribute);
                }
            }
        }, cancellationToken);

        var entries = new List<LdapEntry>();
        for (var received = 0; received < MaxMessagesPerSearch; received++)
        {
            var (operation, message) = await ReceiveAsync(cancellationToken);
            if (operation == SearchDone)
                return (Read(() => ReadResult(message, SearchDone)), entries);
            if (operation == SearchEntry && entries.Count < MaxEntries)
                entries.Add(Read(() => ReadEntry(message)));
            // A reference says that there may be more at another server, which is never called.
            else if (operation != SearchReference)
                throw Unexpected();
        }

        throw Unexpected();
    }

    /// <summary>Says goodbye, unless something went wrong, and closes.</summary>
    public async ValueTask DisposeAsync()
    {
        if (!_isBroken)
        {
            try
            {
                using var time = new CancellationTokenSource(GoodbyeTime);
                await SendAsync(writer => writer.WriteNull(UnbindRequest), time.Token);
            }
            catch (Exception exception) when (exception is IOException or OperationCanceledException)
            {
                // It went first.
            }
        }

        await _stream.DisposeAsync();
    }

    // One request at a time: what comes back must bear its number.
    private async Task SendAsync(Action<AsnWriter> write, CancellationToken cancellationToken)
    {
        var writer = new AsnWriter(AsnEncodingRules.BER);
        using (writer.PushSequence())
        {
            writer.WriteInteger(++_lastRequest);
            write(writer);
        }

        // Broken until the answer has come and was understood: a directory that stops in the middle of one gets no goodbye.
        _isBroken = true;
        await _stream.WriteAsync(writer.Encode(), cancellationToken);
    }

    private async Task<(Asn1Tag Operation, AsnReader Message)> ReceiveAsync(CancellationToken cancellationToken)
    {
        _isBroken = true;
        var start = new byte[6];
        await _stream.ReadExactlyAsync(start.AsMemory(0, 2), cancellationToken);
        if (start[0] != MessageTag)
            throw Unexpected();

        // Up to 127 in one byte; else how many bytes the length takes, then the length. LDAP forbids the form without a length.
        var (extra, length) = (0, (uint)start[1]);
        if (length >= 0x80)
        {
            extra = start[1] & 0x7f;
            if (extra is 0 or > 4)
                throw Unexpected();
            await _stream.ReadExactlyAsync(start.AsMemory(2, extra), cancellationToken);
            length = 0;
            foreach (var part in start.AsSpan(2, extra))
                length = (length << 8) | part;
        }

        if (length > MaxMessageLength)
            throw new LdapProtocolException("The answer is too long.");

        // Whole, with its start, for the reader. Memory is taken only now.
        var whole = new byte[2 + extra + (int)length];
        start.AsSpan(0, 2 + extra).CopyTo(whole);
        await _stream.ReadExactlyAsync(whole.AsMemory(2 + extra), cancellationToken);

        return Read(() =>
        {
            var message = new AsnReader(whole, AsnEncodingRules.BER).ReadSequence();
            // Number 0 is the server's own notice that it's closing.
            if (!message.TryReadInt32(out var request) || request != _lastRequest)
                throw Unexpected();
            var answer = (message.PeekTag(), message);
            _isBroken = false;
            return answer;
        });
    }

    private static LdapResult ReadResult(AsnReader message, Asn1Tag operation)
    {
        var result = message.ReadSequence(operation);
        var code = (int)result.ReadEnumeratedValue<ResultCode>();
        _ = ReadBytes(result);
        return new LdapResult(code, Encoding.UTF8.GetString(ReadBytes(result)));
    }

    private static LdapEntry ReadEntry(AsnReader message)
    {
        var entry = message.ReadSequence(SearchEntry);
        var name = Encoding.UTF8.GetString(ReadBytes(entry));
        var attributes = new Dictionary<string, IReadOnlyList<byte[]>>(StringComparer.OrdinalIgnoreCase);
        for (var list = entry.ReadSequence(); list.HasData;)
        {
            var attribute = list.ReadSequence();
            var type = Encoding.UTF8.GetString(ReadBytes(attribute));
            var values = new List<byte[]>();
            for (var set = attribute.ReadSetOf(skipSortOrderValidation: true); set.HasData;)
                values.Add(ReadBytes(set));
            attributes[type] = values;
        }

        return new LdapEntry(name, attributes);
    }

    // LDAP's texts come in one piece. The format also has one made of pieces, themselves in pieces, to any depth: never read here.
    private static byte[] ReadBytes(AsnReader reader) =>
        reader.TryReadPrimitiveOctetString(out var bytes) ? bytes.ToArray() : throw Unexpected();

    private static void WriteText(AsnWriter writer, string text) => writer.WriteOctetString(Encoding.UTF8.GetBytes(text));

    // The reader's own exceptions say that it isn't the format.
    private static T Read<T>(Func<T> read)
    {
        try
        {
            return read();
        }
        catch (Exception exception) when (exception is AsnContentException or InvalidOperationException or ArgumentException or OverflowException)
        {
            throw Unexpected();
        }
    }

    private static LdapProtocolException Unexpected() => new("The answer isn't one that this request can have.");

    private static Asn1Tag Application(int number, bool isConstructed) => new(TagClass.Application, number, isConstructed);

    private enum Scope
    {
        WholeSubtree = 2,
    }

    private enum Aliases
    {
        NeverFollowed = 0,
    }

    // Any number: the enum is only there for the reader.
    private enum ResultCode;
}
