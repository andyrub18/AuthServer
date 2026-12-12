using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Keys;

/// <summary>
/// A tenant's token signing key. The private key is stored protected (ASP.NET Core Data Protection, bound to the tenant):
/// never in clear, and never readable from another tenant's row.
/// </summary>
public sealed class SigningKey : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    /// <summary>The JWS algorithm, such as <c>RS256</c>.</summary>
    public string Algorithm { get; set; } = string.Empty;

    /// <summary>The private key, as protected bytes.</summary>
    public byte[] ProtectedKey { get; set; } = [];

    public DateTimeOffset CreatedAt { get; set; }
}

/// <summary>The current tenant's signing keys.</summary>
public interface ISigningKeyStore
{
    /// <summary>The current tenant's keys, newest first.</summary>
    Task<IReadOnlyList<SigningKey>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Adds the current tenant's first key, unless it already has one. Safe when several server instances try at once:
    /// one key wins, and the others are dropped.
    /// </summary>
    Task AddFirstAsync(SigningKey key, CancellationToken cancellationToken = default);
}
