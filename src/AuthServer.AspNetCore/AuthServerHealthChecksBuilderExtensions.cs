using AuthServer.Core.Tenancy;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthServerHealthChecksBuilderExtensions
{
    /// <summary>The check's name in health reports.</summary>
    public const string DatabaseCheckName = "authserver-database";

    /// <summary>
    /// Adds a check that AuthServer's database answers and holds what startup made (the operators' tenant), for a readiness endpoint
    /// (ADR-0009). The standalone server serves it at <c>/health/ready</c>; an app that embeds AuthServer adds it to its own.
    /// </summary>
    public static IHealthChecksBuilder AddAuthServerDatabase(this IHealthChecksBuilder builder, params string[] tags)
    {
        ArgumentNullException.ThrowIfNull(builder);
        return builder.AddCheck<AuthServerDatabaseHealthCheck>(DatabaseCheckName, HealthStatus.Unhealthy, tags, TimeSpan.FromSeconds(5));
    }
}

/// <summary>
/// Healthy when the database answers a read of the tenants, the one table no tenant owns, and holds the operators' tenant. A store of
/// AuthServer's own, so no health check package is needed (ADR-0009).
/// </summary>
internal sealed class AuthServerDatabaseHealthCheck(ITenantStore tenants) : IHealthCheck
{
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default) =>
        await tenants.FindBySlugAsync(Tenant.SystemSlug, cancellationToken) is not null
            ? HealthCheckResult.Healthy()
            : HealthCheckResult.Unhealthy("The database holds no operators' tenant: AuthServer hasn't initialized it.");
}
