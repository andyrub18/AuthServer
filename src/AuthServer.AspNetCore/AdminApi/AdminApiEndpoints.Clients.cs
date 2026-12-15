using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// The tenant's clients and API scopes, under <c>admin.clients.manage</c> (ADR-0007). Paths use OpenIddict's ids. Admin scopes stay out
/// of reach: a client made or changed here never holds one, and a client that holds one is left to the console.
/// </summary>
internal static partial class AdminApiEndpoints
{
    private static void MapClientsAndScopes(RouteGroupBuilder api)
    {
        var clients = api.MapGroup("clients").RequireAuthorization(AuthServerDefaults.AdminClientsManagePolicy);
        clients.MapGet("", ListClientsAsync);
        clients.MapPost("", CreateClientAsync);
        clients.MapGet("{id:guid}", GetClientAsync);
        clients.MapPatch("{id:guid}", UpdateClientAsync);
        clients.MapDelete("{id:guid}", DeleteClientAsync);
        clients.MapPost("{id:guid}/secret", RotateClientSecretAsync);

        var scopes = api.MapGroup("scopes").RequireAuthorization(AuthServerDefaults.AdminClientsManagePolicy);
        scopes.MapGet("", ListScopesAsync);
        scopes.MapPost("", CreateScopeAsync);
        scopes.MapGet("{id:guid}", GetScopeAsync);
        scopes.MapPatch("{id:guid}", UpdateScopeAsync);
        scopes.MapDelete("{id:guid}", DeleteScopeAsync);
    }

    private static async Task<IResult> ListClientsAsync([FromServices] ClientService clients, CancellationToken cancellationToken)
    {
        var all = await clients.ListDetailsAsync(cancellationToken);
        return AdminApiResults.Ok(new ItemsResponse<ClientResponse>([.. all.Select(client => ClientResponse.From(client))]));
    }

    private static async Task<IResult> GetClientAsync(Guid id, [FromServices] ClientService clients, CancellationToken cancellationToken) =>
        await clients.FindAsync(id.ToString(), cancellationToken) is { } client ? AdminApiResults.Ok(ClientResponse.From(client)) : ClientNotFound();

    private static async Task<IResult> CreateClientAsync(
        HttpContext context, [FromServices] ClientService clients, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<CreateClientRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        if (NullItems(("redirectUris", body.RedirectUris), ("postLogoutRedirectUris", body.PostLogoutRedirectUris), ("scopes", body.Scopes)) is { } nulls)
            return nulls;

        var result = await clients.CreateAsync(
            new ClientInput(
                body.ClientId, body.DisplayName, body.Type, body.RedirectUris ?? [], body.PostLogoutRedirectUris ?? [], body.Scopes ?? [], body.HomeUri),
            forAdminApi: true,
            cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(
                result.Code == ClientService.IdTaken.Code ? StatusCodes.Status409Conflict : StatusCodes.Status400BadRequest, result);

        var created = result.Value!;
        var client = await clients.FindAsync(created.Id, cancellationToken)
            ?? throw new InvalidOperationException($"Client {created.ClientId} was created but can't be read.");
        AdminApiLog.ClientCreated(Logger(context), Caller(context), created.ClientId);
        context.Response.Headers.Location = $"{context.Request.PathBase}/{BasePath}/clients/{created.Id}";
        return AdminApiResults.Ok(ClientResponse.From(client, created.ClientSecret), StatusCodes.Status201Created);
    }

    // A merge patch: lists are replaced whole, null clears the home URL.
    private static async Task<IResult> UpdateClientAsync(
        HttpContext context, Guid id, [FromServices] ClientService clients, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<ClientPatchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var errors = new List<string>();
        if (body.Has(nameof(ClientPatchRequest.DisplayName)) && body.DisplayName is null)
            errors.Add("'displayName' can't be cleared.");
        if (body.Has(nameof(ClientPatchRequest.RedirectUris)) && body.RedirectUris is null)
            errors.Add("'redirectUris' is a list: send [] to remove them all.");
        if (body.Has(nameof(ClientPatchRequest.PostLogoutRedirectUris)) && body.PostLogoutRedirectUris is null)
            errors.Add("'postLogoutRedirectUris' is a list: send [] to remove them all.");
        if (body.Has(nameof(ClientPatchRequest.Scopes)) && body.Scopes is null)
            errors.Add("'scopes' is a list: send [] to remove them all.");
        if (errors.Count > 0)
            return AdminApiResults.Invalid(errors);

        if (NullItems(("redirectUris", body.RedirectUris), ("postLogoutRedirectUris", body.PostLogoutRedirectUris), ("scopes", body.Scopes)) is { } nulls)
            return nulls;

        // The base the patch applies to. ClientService checks admin scopes again on the client it writes.
        if (await clients.FindAsync(id.ToString(), cancellationToken) is not { } client)
            return ClientNotFound();

        var scopes = body.Has(nameof(ClientPatchRequest.Scopes)) ? body.Scopes! : client.ApiScopes;
        var update = new ClientUpdate(
            body.Has(nameof(ClientPatchRequest.DisplayName)) ? body.DisplayName! : client.DisplayName ?? string.Empty,
            body.Has(nameof(ClientPatchRequest.RedirectUris)) ? body.RedirectUris! : client.RedirectUris,
            body.Has(nameof(ClientPatchRequest.PostLogoutRedirectUris)) ? body.PostLogoutRedirectUris! : client.PostLogoutRedirectUris,
            scopes,
            body.Has(nameof(ClientPatchRequest.HomeUri)) ? body.HomeUri : client.HomeUri);

        var result = await clients.UpdateAsync(client.Id, update, forAdminApi: true, cancellationToken);
        if (!result.Succeeded)
            return ClientFailure(result);

        AdminApiLog.ClientUpdated(Logger(context), Caller(context), client.ClientId);
        return await clients.FindAsync(client.Id, cancellationToken) is { } updated ? AdminApiResults.Ok(ClientResponse.From(updated)) : ClientNotFound();
    }

    // OpenIddict deletes the client's grants and tokens with it.
    private static async Task<IResult> DeleteClientAsync(
        HttpContext context, Guid id, [FromServices] ClientService clients, CancellationToken cancellationToken)
    {
        if (await clients.FindAsync(id.ToString(), cancellationToken) is not { } client)
            return ClientNotFound();

        var result = await clients.DeleteAsync(client.Id, forAdminApi: true, cancellationToken);
        if (!result.Succeeded)
            return ClientFailure(result);

        AdminApiLog.ClientDeleted(Logger(context), Caller(context), client.ClientId);
        return Results.NoContent();
    }

    // The old secret stops at once, and so do the client's own tokens; the new one is shown this once.
    private static async Task<IResult> RotateClientSecretAsync(
        HttpContext context, Guid id, [FromServices] ClientService clients, CancellationToken cancellationToken)
    {
        if (await clients.FindAsync(id.ToString(), cancellationToken) is not { } client)
            return ClientNotFound();

        var result = await clients.RotateSecretAsync(client.Id, forAdminApi: true, cancellationToken);
        if (!result.Succeeded)
            return ClientFailure(result);

        AdminApiLog.ClientSecretRotated(Logger(context), Caller(context), client.ClientId);
        return AdminApiResults.Ok(ClientResponse.From(client, result.Value));
    }

    private static async Task<IResult> ListScopesAsync([FromServices] ScopeService scopes, CancellationToken cancellationToken)
    {
        var all = await scopes.ListDetailsAsync(cancellationToken);
        return AdminApiResults.Ok(new ItemsResponse<ScopeResponse>([.. all.Select(ScopeResponse.From)]));
    }

    private static async Task<IResult> GetScopeAsync(Guid id, [FromServices] ScopeService scopes, CancellationToken cancellationToken) =>
        await scopes.FindAsync(id.ToString(), cancellationToken) is { } scope ? AdminApiResults.Ok(ScopeResponse.From(scope)) : ScopeNotFound();

    private static async Task<IResult> CreateScopeAsync(
        HttpContext context, [FromServices] ScopeService scopes, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<CreateScopeRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        if (NullItems(("resources", body.Resources)) is { } nulls)
            return nulls;

        var result = await scopes.CreateAsync(new ScopeInput(body.Name, body.DisplayName, body.Description, body.Resources ?? []), cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(
                result.Code == ScopeService.NameTaken.Code ? StatusCodes.Status409Conflict : StatusCodes.Status400BadRequest, result);

        var scope = await scopes.FindAsync(result.Value!, cancellationToken)
            ?? throw new InvalidOperationException($"API scope {result.Value} was created but can't be read.");
        AdminApiLog.ApiScopeCreated(Logger(context), Caller(context), scope.Name);
        context.Response.Headers.Location = $"{context.Request.PathBase}/{BasePath}/scopes/{scope.Id}";
        return AdminApiResults.Ok(ScopeResponse.From(scope), StatusCodes.Status201Created);
    }

    // A merge patch: null clears the display name or the description; the resources are replaced whole ([] for the scope's name).
    private static async Task<IResult> UpdateScopeAsync(
        HttpContext context, Guid id, [FromServices] ScopeService scopes, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<ScopePatchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        if (body.Has(nameof(ScopePatchRequest.Resources)) && body.Resources is null)
            return AdminApiResults.Invalid("'resources' is a list: send [] for the scope's own name.");
        if (NullItems(("resources", body.Resources)) is { } nulls)
            return nulls;

        if (await scopes.FindAsync(id.ToString(), cancellationToken) is not { } scope)
            return ScopeNotFound();

        var update = new ScopeUpdate(
            body.Has(nameof(ScopePatchRequest.DisplayName)) ? body.DisplayName : scope.DisplayName,
            body.Has(nameof(ScopePatchRequest.Description)) ? body.Description : scope.Description,
            body.Has(nameof(ScopePatchRequest.Resources)) ? body.Resources! : scope.Resources);

        var result = await scopes.UpdateAsync(scope.Id, update, cancellationToken);
        if (!result.Succeeded)
            return result.Code == ScopeService.NotFound.Code ? ScopeNotFound() : AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

        AdminApiLog.ApiScopeUpdated(Logger(context), Caller(context), scope.Name);
        return await scopes.FindAsync(scope.Id, cancellationToken) is { } updated ? AdminApiResults.Ok(ScopeResponse.From(updated)) : ScopeNotFound();
    }

    // Refused while a client is allowed the scope: the caller takes it off those clients first.
    private static async Task<IResult> DeleteScopeAsync(
        HttpContext context, Guid id, [FromServices] ScopeService scopes, CancellationToken cancellationToken)
    {
        if (await scopes.FindAsync(id.ToString(), cancellationToken) is not { } scope)
            return ScopeNotFound();

        var result = await scopes.DeleteAsync(scope.Id, cancellationToken);
        if (!result.Succeeded)
        {
            if (result.Code != ScopeService.InUse.Code)
                return ScopeNotFound();

            var clientIds = await scopes.ClientsAllowedAsync(scope.Name, cancellationToken);
            return AdminApiResults.Problem(StatusCodes.Status409Conflict, ScopeService.InUse.Code, ScopeService.InUse.Message, clientIds: clientIds);
        }

        AdminApiLog.ApiScopeDeleted(Logger(context), Caller(context), scope.Name);
        return Results.NoContent();
    }

    private static IResult ClientNotFound() => AdminApiResults.NotFound(ClientService.NotFound.Code, ClientService.NotFound.Message);

    // A failure from ClientService, by its code: a missing client, one left to the console, or a public client's absent secret.
    private static IResult ClientFailure(AdminResult result) =>
        ClientConflict(result.Code) ?? AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

    private static IResult ClientFailure<T>(AdminResult<T> result) =>
        ClientConflict(result.Code) ?? AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

    private static IResult? ClientConflict(string? code) =>
        code == ClientService.NotFound.Code ? ClientNotFound()
        : code == ClientService.Protected.Code ? AdminApiResults.Problem(StatusCodes.Status409Conflict, ClientService.Protected)
        : code == ClientService.NoSecret.Code ? AdminApiResults.Problem(StatusCodes.Status409Conflict, ClientService.NoSecret)
        : null;

    // System.Text.Json reads null list items even where the type says they can't be: refuse them, as Core never expects one.
    private static IResult? NullItems(params (string Member, IReadOnlyList<string>? Items)[] lists)
    {
        var errors = lists.Where(list => list.Items?.Any(item => item is null) == true).Select(list => $"'{list.Member}' can't hold null.").ToList();
        return errors.Count > 0 ? AdminApiResults.Invalid(errors) : null;
    }

    private static IResult ScopeNotFound() => AdminApiResults.NotFound(ScopeService.NotFound.Code, ScopeService.NotFound.Message);
}
