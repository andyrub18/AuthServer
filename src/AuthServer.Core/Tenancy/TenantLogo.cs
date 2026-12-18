namespace AuthServer.Core.Tenancy;

/// <summary>A tenant's logo (ADR-0016): a PNG, JPEG or WebP of at most 200 KB, served to anyone at <c>/t/{slug}/Auth/Branding/Logo</c>.</summary>
public sealed class TenantLogo : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    /// <summary>One of <see cref="Branding.LogoTypes"/>, which the content's first bytes match.</summary>
    public string ContentType { get; set; } = string.Empty;

    public byte[] Content { get; set; } = [];

    /// <summary>The content's SHA-256, in lowercase hexadecimal: its ETag.</summary>
    public string ContentHash { get; set; } = string.Empty;

    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>What pages and emails need to show a logo, without its bytes.</summary>
/// <param name="Version">A short form of its hash, for its URL: a new logo gets a new URL, past the caches.</param>
public sealed record TenantLogoInfo(string ContentType, string ContentHash, DateTimeOffset UpdatedAt)
{
    public string Version => ContentHash[..16];
}

/// <summary>The current tenant's logo.</summary>
public interface ITenantLogoStore
{
    Task<TenantLogoInfo?> FindInfoAsync(CancellationToken cancellationToken = default);

    Task<TenantLogo?> FindAsync(CancellationToken cancellationToken = default);

    /// <summary>Sets the logo, replacing the one there may be.</summary>
    Task SaveAsync(string contentType, byte[] content, string contentHash, DateTimeOffset updatedAt, CancellationToken cancellationToken = default);

    /// <summary>False when there was none.</summary>
    Task<bool> DeleteAsync(CancellationToken cancellationToken = default);
}
