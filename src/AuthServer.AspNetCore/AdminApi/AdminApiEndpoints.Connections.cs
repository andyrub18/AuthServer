using AuthServer.AspNetCore.Upstream;
using AuthServer.Core;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// The tenant's connections to its own identity providers, under <c>admin.connections.manage</c> (ADR-0030, ADR-0034, ADR-0035): a client that holds it can
/// let a provider sign in as the tenant's users, administrators apart. A connection's secret goes in and never comes out.
/// </summary>
internal static partial class AdminApiEndpoints
{
    private static void MapConnections(RouteGroupBuilder api)
    {
        var connections = api.MapGroup("connections").RequireAuthorization(AuthServerDefaults.AdminConnectionsManagePolicy);
        connections.MapGet("", ListConnectionsAsync);
        connections.MapPost("", CreateConnectionAsync);
        connections.MapGet("{id:guid}", GetConnectionAsync);
        connections.MapPatch("{id:guid}", UpdateConnectionAsync);
        connections.MapDelete("{id:guid}", DeleteConnectionAsync);
    }

    private static async Task<IResult> ListConnectionsAsync(
        HttpContext context, [FromServices] ConnectionService connections, [FromServices] ITenantContext tenants,
        [FromServices] IOptions<AuthServerOptions> options, CancellationToken cancellationToken)
    {
        var all = await connections.ListAsync(cancellationToken);
        return AdminApiResults.Ok(new ItemsResponse<ConnectionResponse>([.. all.Select(connection => Shown(context, tenants, options, connection))]));
    }

    private static async Task<IResult> GetConnectionAsync(
        HttpContext context, Guid id, [FromServices] ConnectionService connections, [FromServices] ITenantContext tenants,
        [FromServices] IOptions<AuthServerOptions> options, CancellationToken cancellationToken) =>
        await connections.FindAsync(id, cancellationToken) is { } connection
            ? AdminApiResults.Ok(Shown(context, tenants, options, connection))
            : ConnectionNotFound();

    private static async Task<IResult> CreateConnectionAsync(
        HttpContext context, [FromServices] ConnectionService connections, [FromServices] ITenantContext tenants,
        [FromServices] IOptions<AuthServerOptions> options, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<CreateConnectionRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;
        if (NullItems(("domains", body.Domains), ("certificates", body.Certificates)) is { } nulls)
            return nulls;

        var input = SamlSettings.Fill(
            new ConnectionInput(
                body.Kind, body.Name, body.ClientId, body.ClientSecret, body.Domains, body.DirectoryId, body.Issuer, body.CreateUsers, body.Required,
                body.TrustsSecondFactor, body.Enabled, body.SignInUrl, body.Certificates, body.SubjectAttribute, body.ToLdap()),
            body.Metadata, out var error);
        if (input is null)
            return AdminApiResults.Invalid(error!);

        var result = await connections.CreateAsync(input, cancellationToken);
        if (!result.Succeeded)
            return ConnectionFailure(result);

        var connection = result.Value!;
        AdminApiLog.ConnectionCreated(Logger(context), Caller(context), connection.Id);
        context.Response.Headers.Location = $"{context.Request.PathBase}/{BasePath}/connections/{connection.Id}";
        return AdminApiResults.Ok(Shown(context, tenants, options, connection), StatusCodes.Status201Created);
    }

    // A merge patch: the domains and the certificates are replaced whole, and nothing can be cleared. What's fixed isn't a member of it.
    private static async Task<IResult> UpdateConnectionAsync(
        HttpContext context, Guid id, [FromServices] ConnectionService connections, [FromServices] ITenantContext tenants,
        [FromServices] IOptions<AuthServerOptions> options, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<ConnectionPatchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;
        if (body.Cleared() is { Count: > 0 } cleared)
            return AdminApiResults.Invalid([.. cleared.Select(member => $"'{member}' can't be cleared.")]);
        if (NullItems(("domains", body.Domains), ("certificates", body.Certificates)) is { } nulls)
            return nulls;

        var changes = SamlSettings.Fill(
            new ConnectionChanges(
                body.Name, body.ClientId, body.ClientSecret, body.Domains, body.CreateUsers, body.Required, body.TrustsSecondFactor, body.Enabled,
                body.SignInUrl, body.Certificates, Ldap: body.ToLdap()),
            body.Metadata, out var error);
        if (changes is null)
            return AdminApiResults.Invalid(error!);

        var result = await connections.UpdateAsync(id, changes, cancellationToken);
        if (!result.Succeeded)
            return ConnectionFailure(result);

        AdminApiLog.ConnectionUpdated(Logger(context), Caller(context), id);
        return AdminApiResults.Ok(Shown(context, tenants, options, result.Value!));
    }

    // Its links go with it, and the users stay.
    private static async Task<IResult> DeleteConnectionAsync(
        HttpContext context, Guid id, [FromServices] ConnectionService connections, CancellationToken cancellationToken)
    {
        if (!(await connections.DeleteAsync(id, cancellationToken)).Succeeded)
            return ConnectionNotFound();

        AdminApiLog.ConnectionDeleted(Logger(context), Caller(context), id);
        return Results.NoContent();
    }

    private static ConnectionResponse Shown(
        HttpContext context, ITenantContext tenants, IOptions<AuthServerOptions> options, ConnectionDetails connection)
    {
        var (slug, origin) = (tenants.Current!.Slug, options.Value.PublicOrigin);
        return connection.Kind switch
        {
            ConnectionKind.Saml => ConnectionResponse.From(connection, redirectUri: null, SamlAddresses.Of(context, slug, origin, connection.Id)),
            ConnectionKind.Ldap => ConnectionResponse.From(connection, redirectUri: null, saml: null),
            _ => ConnectionResponse.From(connection, UpstreamProvider.RedirectUri(context, slug, origin, connection.Id), saml: null),
        };
    }

    private static IResult ConnectionNotFound() => AdminApiResults.NotFound(ConnectionService.NotFound.Code, ConnectionService.NotFound.Message);

    private static IResult ConnectionFailure(AdminResult<ConnectionDetails> result) =>
        result.Code == ConnectionService.NotFound.Code ? ConnectionNotFound()
        : AdminApiResults.Problem(
            result.Code == ConnectionService.DomainTaken.Code || result.Code == ConnectionService.TooMany.Code
                ? StatusCodes.Status409Conflict
                : StatusCodes.Status400BadRequest,
            result);
}
