using AuthServer.Core.Email;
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

    // Each writes its own columns: an operator's change and a tenant administrator's don't undo each other.
    public Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default) =>
        db.Tenants.Where(row => row.Id == tenant.Id).ExecuteUpdateAsync(set => set
            .SetProperty(row => row.DisplayName, tenant.DisplayName)
            .SetProperty(row => row.SignUp, tenant.SignUp)
            .SetProperty(row => row.Status, tenant.Status)
            .SetProperty(row => row.Theme, tenant.Theme), cancellationToken);

    public Task ChangeSettingsAsync(Guid id, Func<Tenant, bool> change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);

        // Tried again whole when PostgreSQL refuses it for a conflict (ConflictRetryStrategy): each attempt reads the tenant again.
        return db.Database.CreateExecutionStrategy().ExecuteAsync(async cancellation =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(cancellation);

            // Changes to the same tenant queue here, and each reads the tenant once it holds the row. The lock is the one an UPDATE
            // takes: sign-ins, whose new rows only refer to the tenant, don't wait for it.
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.tenants WHERE id = {id} FOR NO KEY UPDATE", cancellation);
            var tenant = await FindAsync(id, cancellation) ?? throw new InvalidOperationException($"Tenant {id} no longer exists.");

            if (change(tenant))
            {
                await db.Tenants.Where(row => row.Id == id).ExecuteUpdateAsync(set => set
                    .SetProperty(row => row.Languages, tenant.Languages)
                    .SetProperty(row => row.DefaultLanguage, tenant.DefaultLanguage)
                    .SetProperty(row => row.AccentColor, tenant.AccentColor)
                    .SetProperty(row => row.EmailSenderName, tenant.EmailSenderName)
                    .SetProperty(row => row.Mfa, tenant.Mfa)
                    .SetProperty(row => row.PasswordMinLength, tenant.PasswordMinLength)
                    .SetProperty(row => row.Lifetimes, tenant.Lifetimes), cancellation);
            }

            await transaction.CommitAsync(cancellation);
        }, cancellationToken);
    }
}

internal sealed class TenantLogoStore(AuthServerDbContext db) : ITenantLogoStore
{
    public Task<TenantLogoInfo?> FindInfoAsync(CancellationToken cancellationToken = default) =>
        db.TenantLogos.AsNoTracking()
            .Select(logo => new TenantLogoInfo(logo.ContentType, logo.ContentHash, logo.UpdatedAt))
            .SingleOrDefaultAsync(cancellationToken);

    public Task<TenantLogo?> FindAsync(CancellationToken cancellationToken = default) =>
        db.TenantLogos.AsNoTracking().SingleOrDefaultAsync(cancellationToken);

    // One statement, so two uploads at once leave one logo rather than a conflict. Row-level security checks the tenant.
    public async Task SaveAsync(
        string contentType, byte[] content, string contentHash, DateTimeOffset updatedAt, CancellationToken cancellationToken = default)
    {
        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("A logo belongs to a tenant.");
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.tenant_logos (id, tenant_id, content_type, content, content_hash, updated_at)
            VALUES ({Guid.CreateVersion7()}, {tenantId}, {contentType}, {content}, {contentHash}, {updatedAt})
            ON CONFLICT (tenant_id) DO UPDATE SET content_type = excluded.content_type, content = excluded.content,
                content_hash = excluded.content_hash, updated_at = excluded.updated_at
            """, cancellationToken);
    }

    public async Task<bool> DeleteAsync(CancellationToken cancellationToken = default) =>
        await db.TenantLogos.ExecuteDeleteAsync(cancellationToken) > 0;
}

internal sealed class EmailTemplateStore(AuthServerDbContext db) : IEmailTemplateStore
{
    public Task<EmailTemplate?> FindAsync(string message, string language, CancellationToken cancellationToken = default) =>
        db.EmailTemplates.AsNoTracking()
            .SingleOrDefaultAsync(template => template.Message == message && template.Language == language, cancellationToken);

    public async Task<IReadOnlyList<EmailTemplate>> ListAsync(CancellationToken cancellationToken = default) =>
        await db.EmailTemplates.AsNoTracking()
            .OrderBy(template => template.Message).ThenBy(template => template.Language)
            .ToListAsync(cancellationToken);

    // One statement, as for logos: two saves at once leave the later one.
    public async Task SaveAsync(
        string message, string language, string subject, string body, DateTimeOffset updatedAt, CancellationToken cancellationToken = default)
    {
        var tenantId = db.CurrentTenantId ?? throw new InvalidOperationException("A template belongs to a tenant.");
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO auth.email_templates (id, tenant_id, message, language, subject, body, updated_at)
            VALUES ({Guid.CreateVersion7()}, {tenantId}, {message}, {language}, {subject}, {body}, {updatedAt})
            ON CONFLICT (tenant_id, message, language) DO UPDATE SET subject = excluded.subject, body = excluded.body,
                updated_at = excluded.updated_at
            """, cancellationToken);
    }

    public async Task<bool> DeleteAsync(string message, string language, CancellationToken cancellationToken = default) =>
        await db.EmailTemplates.Where(template => template.Message == message && template.Language == language)
            .ExecuteDeleteAsync(cancellationToken) > 0;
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
