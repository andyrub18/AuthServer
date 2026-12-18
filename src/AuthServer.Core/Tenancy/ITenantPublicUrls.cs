namespace AuthServer.Core.Tenancy;

/// <summary>
/// The absolute addresses of a tenant's public resources, for emails (ADR-0016). The web layer knows them: from
/// <c>AuthServer:PublicOrigin</c>, else from the request being served.
/// </summary>
public interface ITenantPublicUrls
{
    /// <summary>The address of the tenant's logo, or null when none is known.</summary>
    string? Logo(CurrentTenant tenant, TenantLogoInfo logo);
}
