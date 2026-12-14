using System.Collections.Concurrent;
using System.Security.Cryptography;
using AuthServer.Core.Keys;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Server;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// Gives each OpenIddict transaction its tenant's options: the regular configuration, but signing with the tenant's own keys.
/// OpenIddict reads every key it signs, validates or publishes with from the transaction's options (ADR-0001).
/// </summary>
internal sealed class TenantServerFactory(
    ILogger<OpenIddictServerDispatcher> logger,
    ITenantContext tenantContext,
    TenantServerOptions tenantOptions,
    TenantSigningKeys signingKeys) : IOpenIddictServerFactory
{
    // OpenIddict logs requests and responses through the transaction's logger: nothing personal may reach the host's logs.
    private readonly RedactingLogger _logger = new(logger);

    public async ValueTask<OpenIddictServerTransaction> CreateTransactionAsync() => new()
    {
        Logger = _logger,
        Options = tenantContext.Current is { } tenant
            ? await tenantOptions.GetAsync(tenant.Id, signingKeys)
            : tenantOptions.Tenantless,
    };
}

/// <summary>Each tenant's OpenIddict options, built once per process, and the options for requests without a tenant.</summary>
internal sealed class TenantServerOptions(IOptionsFactory<OpenIddictServerOptions> factory)
{
    private readonly ConcurrentDictionary<Guid, Lazy<Task<OpenIddictServerOptions>>> _options = new();

    private readonly Lazy<OpenIddictServerOptions> _tenantless = new(() => CreateTenantless(factory));

    /// <summary>
    /// Options with no endpoint: outside a tenant, OpenIddict recognizes no request, so it never publishes a discovery
    /// document or a key, nor issues a token, whatever the host app's middleware order (ADR-0001: there is no tenant-less issuer).
    /// </summary>
    public OpenIddictServerOptions Tenantless => _tenantless.Value;

    public async Task<OpenIddictServerOptions> GetAsync(Guid tenantId, TenantSigningKeys signingKeys)
    {
        var entry = _options.GetOrAdd(tenantId, _ => new Lazy<Task<OpenIddictServerOptions>>(() => BuildAsync(signingKeys)));

        try
        {
            return await entry.Value;
        }
        catch
        {
            // Don't keep a failure (a database outage, say): the next request tries again.
            _options.TryRemove(KeyValuePair.Create(tenantId, entry));
            throw;
        }
    }

    private async Task<OpenIddictServerOptions> BuildAsync(TenantSigningKeys signingKeys)
    {
        var credentials = await signingKeys.GetAsync();

        // A fresh instance from the regular configuration (same endpoints, flows, lifetimes and encryption keys),
        // then the tenant's signing keys instead of the default one. The validation parameters read this list lazily.
        var options = factory.Create(Options.DefaultName);
        options.SigningCredentials.Clear();
        options.SigningCredentials.AddRange(credentials);
        return options;
    }

    private static OpenIddictServerOptions CreateTenantless(IOptionsFactory<OpenIddictServerOptions> factory)
    {
        var options = factory.Create(Options.DefaultName);
        foreach (var endpoints in new[]
        {
            options.AuthorizationEndpointUris, options.ConfigurationEndpointUris, options.DeviceAuthorizationEndpointUris,
            options.EndSessionEndpointUris, options.EndUserVerificationEndpointUris, options.IntrospectionEndpointUris,
            options.JsonWebKeySetEndpointUris, options.PushedAuthorizationEndpointUris, options.RevocationEndpointUris,
            options.TokenEndpointUris, options.UserInfoEndpointUris,
        })
        {
            endpoints.Clear();
        }

        return options;
    }
}

/// <summary>Reads the current tenant's signing keys, creating the first one when the tenant has none.</summary>
internal sealed class TenantSigningKeys(
    ISigningKeyStore store, ITenantContext tenantContext, IDataProtectionProvider dataProtection, TimeProvider timeProvider)
{
    private const string Purpose = "AuthServer.SigningKeys.v1";

    public async Task<IReadOnlyList<SigningCredentials>> GetAsync(CancellationToken cancellationToken = default)
    {
        var tenant = tenantContext.Current ?? throw new InvalidOperationException("Signing keys belong to a tenant.");

        // Bound to the tenant: a protected key copied into another tenant's row doesn't unprotect there.
        var protector = dataProtection.CreateProtector(Purpose, tenant.Id.ToString());

        var keys = await store.ListAsync(cancellationToken);
        if (keys.Count == 0)
        {
            // Another instance may be creating it too: the store keeps only the first.
            await store.AddFirstAsync(Create(protector), cancellationToken);
            keys = await store.ListAsync(cancellationToken);
        }

        // Newest first: OpenIddict signs with the first one and publishes them all.
        return [.. keys.Select(key => Load(key, protector))];
    }

    private SigningKey Create(IDataProtector protector)
    {
        using var rsa = RSA.Create(2048);
        return new SigningKey
        {
            Algorithm = SecurityAlgorithms.RsaSha256,
            ProtectedKey = protector.Protect(rsa.ExportPkcs8PrivateKey()),
            CreatedAt = timeProvider.GetUtcNow(),
        };
    }

    private static SigningCredentials Load(SigningKey key, IDataProtector protector)
    {
        var rsa = RSA.Create();
        rsa.ImportPkcs8PrivateKey(protector.Unprotect(key.ProtectedKey), out _);
        return new SigningCredentials(new RsaSecurityKey(rsa) { KeyId = key.Id.ToString("N") }, key.Algorithm);
    }
}
