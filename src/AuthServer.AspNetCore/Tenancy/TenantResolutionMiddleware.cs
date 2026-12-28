using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>
/// Reads the tenant from <c>/t/{slug}/…</c>, sets it for the request, and moves <c>/t/{slug}</c> into <c>PathBase</c>:
/// OpenIddict then builds the tenant's issuer and endpoints from it, and the session cookie takes it as its path (ADR-0001).
/// Every other request passes through untouched: the host app's routes are its own, and the server's endpoints and pages
/// answer 404 by themselves when they have no tenant.
/// </summary>
internal sealed class TenantResolutionMiddleware(RequestDelegate next)
{
    // Under /t/{slug}, only the server's own paths exist: the host app's routes aren't mirrored into every tenant.
    private static readonly PathString[] ServerPaths =
    [
        new("/connect"),
        new("/api/admin"),
        new("/scim"),
        new(AuthServerDefaults.HomePath),
        new("/.well-known/openid-configuration"),
        new("/.well-known/jwks"),
        new("/_content/AuthServer.AspNetCore"),
    ];

    public async Task InvokeAsync(HttpContext context, ITenantStore tenants, TenantContext tenantContext)
    {
        var request = context.Request;

        // Case-sensitive, like the slug, and like browsers matching the session cookie's path.
        if (!request.Path.StartsWithSegments(TenantPaths.Prefix, StringComparison.Ordinal, out var afterPrefix))
        {
            await next(context);
            return;
        }

        // Routing or authentication already ran with the full path, and OpenIddict without a tenant: fail loudly.
        if (context.Features.Get<IAuthenticationFeature>() is not null || context.GetEndpoint() is not null)
            throw new InvalidOperationException(
                "Call app.UseAuthServerTenancy() before UseRouting() and UseAuthentication(), and call those explicitly. See README.md.");

        var slug = FirstSegment(afterPrefix, out var remainder);
        if (slug is null || !ServerPaths.Any(path => remainder.StartsWithSegments(path)))
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        var tenant = await tenants.FindBySlugAsync(slug, context.RequestAborted);
        if (tenant is null || tenant.Status != TenantStatus.Active)
        {
            context.Response.StatusCode = StatusCodes.Status404NotFound;
            return;
        }

        tenantContext.Use(CurrentTenant.From(tenant));

        var originalPathBase = request.PathBase;
        var originalPath = request.Path;
        TenantPaths.SetAppPathBase(context, originalPathBase);
        request.PathBase = originalPathBase.Add(TenantPaths.Root(tenant.Slug));
        request.Path = remainder;

        try
        {
            await next(context);
        }
        finally
        {
            request.PathBase = originalPathBase;
            request.Path = originalPath;
        }
    }

    /// <summary>"/acme/connect/token" gives "acme" and "/connect/token". Slugs are lowercase: "/ACME" finds nothing.</summary>
    internal static string? FirstSegment(PathString path, out PathString remainder)
    {
        remainder = PathString.Empty;
        var value = path.Value;
        if (string.IsNullOrEmpty(value) || value[0] != '/' || value.Length == 1)
            return null;

        var end = value.IndexOf('/', 1);
        if (end < 0)
            return value[1..];

        remainder = new PathString(value[end..]);
        return value[1..end];
    }
}
