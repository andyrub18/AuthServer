using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Matching;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>Marks the server's own endpoints and pages: inside a tenant, only they answer.</summary>
internal sealed class TenantEndpointMetadata
{
    /// <summary>The <c>/connect</c> endpoints, the admin API and the pages: they exist only inside a tenant.</summary>
    public static readonly TenantEndpointMetadata Instance = new(requiresTenant: true);

    /// <summary>The error page: the host's exception handler can also send requests from outside a tenant there.</summary>
    public static readonly TenantEndpointMetadata AlsoOutsideTenants = new(requiresTenant: false);

    private TenantEndpointMetadata(bool requiresTenant) => RequiresTenant = requiresTenant;

    public bool RequiresTenant { get; }
}

/// <summary>
/// Keeps the server's endpoints and the host app's routes apart (ADR-0001, ADR-0004). Outside a tenant the server's endpoints aren't
/// candidates, so an app's own <c>/api/admin/…</c> or <c>/connect/…</c> keeps working. Inside a tenant only the server's endpoints,
/// pages and static assets are: none of the app's routes answer under <c>/t/{slug}</c>, its catch-alls and fallbacks included.
/// Routing's own answers, such as 405 for a wrong method, stay.
/// </summary>
internal sealed class TenantEndpointMatcherPolicy : MatcherPolicy, IEndpointSelectorPolicy
{
    // The library's static web assets, which the host maps itself (MapStaticAssets): they have no metadata of ours.
    private const string AssetsPrefix = "_content/AuthServer.AspNetCore/";

    public override int Order => 0;

    // Every route: a host route with parameters (a catch-all, a fallback, {controller}/{action}) can match a server path in a tenant.
    public bool AppliesToEndpoints(IReadOnlyList<Endpoint> endpoints) => true;

    public Task ApplyAsync(HttpContext httpContext, CandidateSet candidates)
    {
        var inTenant = TenantRequired.HasTenant(httpContext);
        for (var i = 0; i < candidates.Count; i++)
        {
            if (!candidates.IsValidCandidate(i))
                continue;

            var endpoint = candidates[i].Endpoint;
            var server = endpoint.Metadata.GetMetadata<TenantEndpointMetadata>();
            var dropped = inTenant
                ? server is null && endpoint is RouteEndpoint route && !IsServerAsset(route)
                : server is { RequiresTenant: true };
            if (dropped)
                candidates.SetValidity(i, false);
        }

        return Task.CompletedTask;
    }

    private static bool IsServerAsset(RouteEndpoint endpoint) =>
        endpoint.RoutePattern.RawText?.TrimStart('/').StartsWith(AssetsPrefix, StringComparison.OrdinalIgnoreCase) == true;
}
