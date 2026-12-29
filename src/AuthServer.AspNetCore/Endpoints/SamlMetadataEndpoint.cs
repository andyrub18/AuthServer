using System.Text;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Endpoints;

/// <summary>
/// <c>/connect/upstream/{id}/metadata</c>: AuthServer's own SAML metadata for one connection, to register at its provider (ADR-0034). It
/// holds nothing but two addresses, and is there before the connection is enabled.
/// </summary>
internal static class SamlMetadataEndpoint
{
    public static async Task<IResult> HandleAsync(
        Guid id, HttpContext context, ConnectionService connections, ITenantContext tenants, IOptions<AuthServerOptions> options) =>
        await connections.FindAsync(id, context.RequestAborted) is { Kind: ConnectionKind.Saml }
            ? Results.Text(
                SamlProtocol.Metadata(SamlAddresses.Of(context, tenants.Current!.Slug, options.Value.PublicOrigin, id)),
                "application/samlmetadata+xml", Encoding.UTF8)
            : Results.NotFound();
}
