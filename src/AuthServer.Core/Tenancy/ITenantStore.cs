namespace AuthServer.Core.Tenancy;

/// <summary>Reads and writes tenants. Tenants are the one entity no tenant owns.</summary>
public interface ITenantStore
{
    Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default);

    Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default);

    Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default);

    Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default);
}
