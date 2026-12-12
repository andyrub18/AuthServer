namespace AuthServer.Core.Tenancy;

/// <summary>
/// A customer organization of a product: the boundary for users, clients, keys and settings.
/// It's reached at <c>/t/{Slug}</c>, which is also its issuer, so the slug never changes.
/// </summary>
public sealed class Tenant
{
    /// <summary>The operators' tenant. Its administrators manage the other tenants.</summary>
    public const string SystemSlug = "system";

    public Guid Id { get; set; } = Guid.CreateVersion7();

    public string Slug { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    public TenantStatus Status { get; set; } = TenantStatus.Active;

    public SignUpMode SignUp { get; set; } = SignUpMode.Closed;

    public DateTimeOffset CreatedAt { get; set; }

    public bool IsSystem => Slug == SystemSlug;
}

public enum TenantStatus
{
    Active,

    /// <summary>Nobody can sign in, and its URLs answer 404.</summary>
    Suspended,
}

public enum SignUpMode
{
    /// <summary>Accounts come from administrators (and, later, invitations and upstream providers). The default.</summary>
    Closed,

    /// <summary>Anyone can create an account, after confirming their email.</summary>
    Open,
}
