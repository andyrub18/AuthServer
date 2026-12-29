using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// Tenants, for the operators' service clients: <c>admin.tenants.manage</c>, whose policy also requires the operators' tenant
/// (ADR-0007). Tenants aren't deleted.
/// </summary>
internal static partial class AdminApiEndpoints
{
    private static void MapTenants(RouteGroupBuilder api)
    {
        var tenants = api.MapGroup("tenants").RequireAuthorization(AuthServerDefaults.AdminTenantsManagePolicy);
        tenants.MapGet("", ListTenantsAsync);
        tenants.MapPost("", CreateTenantAsync);
        tenants.MapGet("{id:guid}", GetTenantAsync);
        tenants.MapPatch("{id:guid}", UpdateTenantAsync);
    }

    private static async Task<IResult> ListTenantsAsync(HttpContext context, [FromServices] TenantService tenants, CancellationToken cancellationToken)
    {
        var errors = new List<string>();
        var cursor = ReadCursor(context.Request.Query, errors);
        var limit = ReadLimit(context.Request.Query, TenantService.DefaultPageSize, TenantService.MaxPageSize, errors);
        if (errors.Count > 0)
            return AdminApiResults.Invalid(errors);

        var page = await tenants.ListPageAsync(cursor, limit, cancellationToken);
        return AdminApiResults.Ok(new PageResponse<TenantResponse>([.. page.Items.Select(tenant => TenantResponse.From(tenant, context.Request))], page.Next));
    }

    private static async Task<IResult> GetTenantAsync(
        HttpContext context, Guid id, [FromServices] TenantService tenants, CancellationToken cancellationToken) =>
        await tenants.FindAsync(id, cancellationToken) is { } tenant ? AdminApiResults.Ok(TenantResponse.From(tenant, context.Request)) : TenantNotFound();

    // The tenant and its first administrator, invited by email, as the console's page creates them.
    private static async Task<IResult> CreateTenantAsync(
        HttpContext context, [FromServices] TenantProvisioning provisioning, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<CreateTenantRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var result = await provisioning.CreateAsync(
            new TenantInput(body.Slug, body.DisplayName, body.SignUp, body.Theme), body.Administrator.ToAdministrator(), context.Request, cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(
                result.Code == TenantService.SlugTaken.Code ? StatusCodes.Status409Conflict : StatusCodes.Status400BadRequest, result);

        var tenant = result.Value!;
        AdminApiLog.TenantCreated(Logger(context), Caller(context), tenant.Id);
        context.Response.Headers.Location = $"{context.Request.PathBase}/{BasePath}/tenants/{tenant.Id}";
        return AdminApiResults.Ok(TenantResponse.From(tenant, context.Request), StatusCodes.Status201Created);
    }

    // A merge patch: the display name, sign-up mode, status and theme. Only the theme can be cleared.
    private static async Task<IResult> UpdateTenantAsync(
        HttpContext context, Guid id, [FromServices] TenantService tenants, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<TenantPatchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var errors = new List<string>();
        if (body.Has(nameof(TenantPatchRequest.DisplayName)) && body.DisplayName is null)
            errors.Add("'displayName' can't be cleared.");
        if (body.Has(nameof(TenantPatchRequest.SignUp)) && body.SignUp is null)
            errors.Add("'signUp' can't be cleared.");
        if (body.Has(nameof(TenantPatchRequest.Status)) && body.Status is null)
            errors.Add("'status' can't be cleared.");
        if (errors.Count > 0)
            return AdminApiResults.Invalid(errors);

        if (await tenants.FindAsync(id, cancellationToken) is not { } tenant)
            return TenantNotFound();

        var result = await tenants.UpdateAsync(
            id,
            new TenantUpdate(body.DisplayName ?? tenant.DisplayName, body.SignUp ?? tenant.SignUp, body.Status ?? tenant.Status,
                body.Has(nameof(TenantPatchRequest.Theme)) ? body.Theme : tenant.Theme),
            cancellationToken);
        if (!result.Succeeded)
            return result.Code == TenantService.NotFound.Code ? TenantNotFound() : AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

        AdminApiLog.TenantUpdated(Logger(context), Caller(context), id);
        return await tenants.FindAsync(id, cancellationToken) is { } updated ? AdminApiResults.Ok(TenantResponse.From(updated, context.Request)) : TenantNotFound();
    }

    private static IResult TenantNotFound() => AdminApiResults.NotFound(TenantService.NotFound.Code, TenantService.NotFound.Message);
}
