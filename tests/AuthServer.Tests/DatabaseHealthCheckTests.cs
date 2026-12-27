using AuthServer.Core.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AuthServer.Tests;

/// <summary>
/// The readiness check (ADR-0009): the database answers and holds what startup made. A database that fails to answer surfaces as an
/// exception, which the health check service turns into Unhealthy.
/// </summary>
public sealed class DatabaseHealthCheckTests
{
    [Fact]
    public async Task A_database_with_the_operators_tenant_is_healthy()
    {
        var check = new AuthServerDatabaseHealthCheck(new Tenants(new Tenant { Slug = Tenant.SystemSlug, DisplayName = "Operators" }));

        var result = await check.CheckHealthAsync(new HealthCheckContext(), TestContext.Current.CancellationToken);

        Assert.Equal(HealthStatus.Healthy, result.Status);
    }

    [Fact]
    public async Task A_database_without_it_is_not_ready()
    {
        var check = new AuthServerDatabaseHealthCheck(new Tenants(null));

        var result = await check.CheckHealthAsync(new HealthCheckContext(), TestContext.Current.CancellationToken);

        Assert.Equal(HealthStatus.Unhealthy, result.Status);
    }

    private sealed class Tenants(Tenant? system) : ITenantStore
    {
        public Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default) =>
            Task.FromResult(slug == Tenant.SystemSlug ? system : null);

        public Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<Tenant>> ListPageAsync(Guid? after, int count, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task ChangeSettingsAsync(Guid id, Func<Tenant, bool> change, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
