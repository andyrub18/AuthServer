namespace AuthServer.Core.Tenancy;

/// <summary>
/// A row that belongs to one tenant. Saving stamps the current tenant on new rows and refuses rows of another tenant;
/// queries only ever see the current tenant's rows, and the database enforces the same with row-level security.
/// </summary>
public interface ITenantOwned
{
    /// <summary>Set when the row is first saved, from the current tenant. Never set it yourself.</summary>
    Guid TenantId { get; set; }
}
