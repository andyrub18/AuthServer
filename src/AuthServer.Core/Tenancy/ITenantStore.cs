namespace AuthServer.Core.Tenancy;

/// <summary>Reads and writes tenants. Tenants are the one entity no tenant owns.</summary>
public interface ITenantStore
{
    Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default);

    Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default);

    Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>Up to <paramref name="count"/> tenants by id, after the tenant <paramref name="after"/> when it's given.</summary>
    Task<IReadOnlyList<Tenant>> ListPageAsync(Guid? after, int count, CancellationToken cancellationToken = default);

    Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default);

    /// <summary>Saves the operators' settings: the display name, sign-up mode and status (ADR-0007).</summary>
    Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default);

    /// <summary>
    /// Changes the tenant administrators' settings (ADR-0016, ADR-0021, ADR-0024, ADR-0029): <paramref name="change"/> gets the tenant
    /// as saved now, held until its change is saved, so that of two changes at once the second starts from what the first saved. It
    /// returns false to save nothing, and may be called again, with the tenant read again. Apart from <see cref="UpdateAsync"/>, so
    /// neither overwrites the other's change with what it read before.
    /// </summary>
    Task ChangeSettingsAsync(Guid id, Func<Tenant, bool> change, CancellationToken cancellationToken = default);
}
