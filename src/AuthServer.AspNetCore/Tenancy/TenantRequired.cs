using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>
/// The server's endpoints and pages mean nothing without a tenant (ADR-0001): reached outside <c>/t/{slug}</c>, they answer 404.
/// Applied to them only, never to the host app's routes.
/// </summary>
internal static class TenantRequired
{
    public static bool HasTenant(HttpContext context) => context.RequestServices.GetRequiredService<ITenantContext>().Current is not null;

    /// <summary>For the <c>/connect</c> endpoints.</summary>
    public static ValueTask<object?> EndpointFilter(EndpointFilterInvocationContext context, EndpointFilterDelegate next) =>
        HasTenant(context.HttpContext) ? next(context) : ValueTask.FromResult<object?>(Results.NotFound());

    /// <summary>For the pages of the Auth area. Runs before every other filter, antiforgery included.</summary>
    public sealed class PageFilter : IAuthorizationFilter, IOrderedFilter
    {
        public int Order => int.MinValue;

        public void OnAuthorization(AuthorizationFilterContext context)
        {
            if (!HasTenant(context.HttpContext))
                context.Result = new NotFoundResult();
        }
    }
}
