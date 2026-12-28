using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>
/// The one HTTP client of every call to an identity provider (ADR-0030). A tenant's administrator typed the address it calls, and on a
/// shared server they are a customer: <c>https</c> only, no redirects, no cookies, 10 seconds, 1 MB, and never a private or local
/// address (<see cref="PublicNetwork"/>).
/// </summary>
internal sealed class UpstreamBackchannel : IDisposable
{
    /// <summary>The key of the handler that connects: a service of AuthServer's own, which tests replace.</summary>
    public const string HandlerKey = "AuthServer.Upstream";

    private const long MaxResponseSize = 1024 * 1024;

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(10);

    public UpstreamBackchannel([FromKeyedServices(HandlerKey)] HttpMessageHandler handler)
    {
        // The container disposes the handler.
        Client = new HttpClient(new HttpsOnly(handler), disposeHandler: false) { Timeout = Timeout, MaxResponseContentBufferSize = MaxResponseSize };
        Client.DefaultRequestHeaders.UserAgent.ParseAdd("AuthServer");
    }

    public HttpClient Client { get; }

    public void Dispose() => Client.Dispose();

    // The provider's own document names most of the addresses.
    private sealed class HttpsOnly(HttpMessageHandler inner) : DelegatingHandler(inner)
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            request.RequestUri?.Scheme == Uri.UriSchemeHttps
                ? base.SendAsync(request, cancellationToken)
                : throw new NotHttpsException();
    }
}

/// <summary>A provider's document names an address that isn't <c>https</c>. Its type is what gets logged.</summary>
internal sealed class NotHttpsException() : HttpRequestException("Identity providers are called over https only.");

/// <summary>The name of a provider's address leads to a private or local one only. Its type is what gets logged.</summary>
internal sealed class PrivateAddressException()
    : HttpRequestException("The address is private or local: AuthServer:Connections:AllowPrivateNetworks is off.");

/// <summary>
/// Keeps calls to providers out of the server's own network (ADR-0030). The address is checked as it's connected to, once the name is
/// resolved: a name that leads elsewhere a moment later gets nothing.
/// </summary>
internal static class PublicNetwork
{
    // IANA's special-purpose registries: private, shared, local, documentation, benchmarks, multicast and reserved.
    private static readonly IPNetwork[] ReservedV4 =
    [
        .. new[]
        {
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24",
            "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        }.Select(network => IPNetwork.Parse(network)),
    ];

    // The only block given to public addresses so far, and what is reserved inside it: tunnels that hold an IPv4 address, documentation.
    private static readonly IPNetwork GlobalV6 = IPNetwork.Parse("2000::/3");

    private static readonly IPNetwork[] ReservedV6 =
        [.. new[] { "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20" }.Select(network => IPNetwork.Parse(network))];

    // NAT64: the last four bytes are the IPv4 address it goes to.
    private static readonly IPNetwork TranslatedV4 = IPNetwork.Parse("64:ff9b::/96");

    /// <param name="allowPrivate"><see cref="ConnectionOptions.AllowPrivateNetworks"/>.</param>
    public static SocketsHttpHandler CreateHandler(bool allowPrivate) => new()
    {
        AllowAutoRedirect = false,
        // The proxy would do the connecting, and the check with it.
        UseProxy = false,
        UseCookies = false,
        // A provider that moves is found again soon.
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectCallback = allowPrivate ? null : ConnectAsync,
    };

    /// <summary>Whether <paramref name="address"/> is one that anyone on the internet could call.</summary>
    public static bool Contains(IPAddress address)
    {
        ArgumentNullException.ThrowIfNull(address);
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (address.AddressFamily == AddressFamily.InterNetwork)
            return !Array.Exists(ReservedV4, network => network.Contains(address));
        if (address.AddressFamily != AddressFamily.InterNetworkV6 || address.ScopeId != 0)
            return false;
        return TranslatedV4.Contains(address)
            ? Contains(new IPAddress(address.GetAddressBytes().AsSpan(12)))
            : GlobalV6.Contains(address) && !Array.Exists(ReservedV6, network => network.Contains(address));
    }

    private static async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken cancellationToken)
    {
        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, cancellationToken);
        var allowed = Array.FindAll(addresses, Contains);
        if (allowed.Length == 0)
            throw new PrivateAddressException();

        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(allowed, context.DnsEndPoint.Port, cancellationToken);
            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
