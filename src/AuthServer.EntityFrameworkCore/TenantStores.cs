using AuthServer.Core.Keys;
using AuthServer.Core.Tenancy;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.EntityFrameworkCore;

internal sealed class TenantStore(AuthServerDbContext db) : ITenantStore
{
    public Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default) =>
        db.Tenants.AsNoTracking().SingleOrDefaultAsync(tenant => tenant.Slug == slug, cancellationToken);

    public Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default) =>
        db.Tenants.AsNoTracking().SingleOrDefaultAsync(tenant => tenant.Id == id, cancellationToken);

    public async Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default) =>
        await db.Tenants.AsNoTracking().OrderBy(tenant => tenant.Slug).ToListAsync(cancellationToken);

    public async Task<IReadOnlyList<Tenant>> ListPageAsync(Guid? after, int count, CancellationToken cancellationToken = default)
    {
        var tenants = db.Tenants.AsNoTracking();
        if (after is { } cursor)
            tenants = tenants.Where(tenant => tenant.Id.CompareTo(cursor) > 0);
        return await tenants.OrderBy(tenant => tenant.Id).Take(count).ToListAsync(cancellationToken);
    }

    public async Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default)
    {
        db.Tenants.Add(tenant);
        await db.SaveChangesAsync(cancellationToken);
        db.Entry(tenant).State = EntityState.Detached;
    }

    public async Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default)
    {
        db.Tenants.Update(tenant);
        await db.SaveChangesAsync(cancellationToken);
        db.Entry(tenant).State = EntityState.Detached;
    }
}

internal sealed class SigningKeyStore(AuthServerDbContext db) : ISigningKeyStore
{
    public async Task<IReadOnlyList<SigningKey>> ListAsync(CancellationToken cancellationToken = default) =>
        await db.SigningKeys.AsNoTracking().OrderByDescending(key => key.CreatedAt).ToListAsync(cancellationToken);

    public async Task AddFirstAsync(SigningKey key, CancellationToken cancellationToken = default)
    {
        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("Signing keys belong to a tenant.");

        // Tried again whole when PostgreSQL refuses it for a conflict (ConflictRetryStrategy), so an attempt starts with the key untracked.
        await db.Database.CreateExecutionStrategy().ExecuteAsync(async cancellation =>
        {
            db.Entry(key).State = EntityState.Detached;

            // Instances creating a tenant's first key queue on its row, and each looks again once it holds the lock.
            await using var transaction = await db.Database.BeginTransactionAsync(cancellation);
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.tenants WHERE id = {tenantId} FOR UPDATE", cancellation);

            if (!await db.SigningKeys.AnyAsync(cancellation))
            {
                db.SigningKeys.Add(key);
                await db.SaveChangesAsync(cancellation);
                db.Entry(key).State = EntityState.Detached;
            }

            await transaction.CommitAsync(cancellation);
        }, cancellationToken);
    }
}
