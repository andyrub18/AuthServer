using AuthServer.Core.Connections;
using Microsoft.Extensions.Caching.Memory;
using Microsoft.IdentityModel.Protocols;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>
/// What each connection's provider publishes: its addresses and its keys (ADR-0030). Kept in memory for each connection, and read again
/// from time to time, or when a key is unknown.
/// </summary>
internal sealed class UpstreamMetadata(UpstreamBackchannel backchannel) : IDisposable
{
    // A cache of its own: the app's is the host app's, and may have no limit.
    private readonly MemoryCache _managers = new(new MemoryCacheOptions { SizeLimit = 1000 });

    public IConfigurationManager<OpenIdConnectConfiguration> For(ConnectionDetails connection)
    {
        ArgumentNullException.ThrowIfNull(connection);

        // Only OpenID Connect's kinds come here, and each has an issuer, which never changes: the connection's id is enough.
        var issuer = connection.Issuer!;
        return _managers.GetOrCreate(connection.Id, entry =>
        {
            entry.Size = 1;
            entry.SlidingExpiration = TimeSpan.FromHours(1);
            return new ConfigurationManager<OpenIdConnectConfiguration>(
                issuer.TrimEnd('/') + "/.well-known/openid-configuration",
                new Retriever(issuer),
                new HttpDocumentRetriever(backchannel.Client) { RequireHttps = true });
        })!;
    }

    public void Dispose() => _managers.Dispose();

    /// <summary>
    /// OpenID Connect Discovery's own rule, which the library leaves to its caller: the document must name the issuer it was asked of,
    /// or a provider could speak for another one.
    /// </summary>
    private sealed class Retriever(string issuer) : IConfigurationRetriever<OpenIdConnectConfiguration>
    {
        public async Task<OpenIdConnectConfiguration> GetConfigurationAsync(string address, IDocumentRetriever retriever, CancellationToken cancel)
        {
            var configuration = await OpenIdConnectConfigurationRetriever.GetAsync(address, retriever, cancel);
            if (!string.Equals(configuration.Issuer, issuer, StringComparison.Ordinal))
                throw new WrongIssuerException();

            // The browser goes to the first one, which the HTTP client's own check never sees.
            if (!IsHttps(configuration.AuthorizationEndpoint) || !IsHttps(configuration.TokenEndpoint))
                throw new NotHttpsException();
            return configuration;
        }

        private static bool IsHttps(string? address) => Uri.TryCreate(address, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps;
    }
}

/// <summary>A provider's document names another issuer than the connection's. Its type is what gets logged.</summary>
internal sealed class WrongIssuerException() : Exception("The provider's document names another issuer.");
