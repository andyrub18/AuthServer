using AuthServer.Core.Tenancy;
using OpenIddict.EntityFrameworkCore.Models;

namespace AuthServer.EntityFrameworkCore;

/// <summary>OpenIddict's client application, owned by a tenant.</summary>
public sealed class AuthServerApplication
    : OpenIddictEntityFrameworkCoreApplication<Guid, AuthServerAuthorization, AuthServerToken>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>OpenIddict's authorization (a user's grant to a client), owned by a tenant.</summary>
public sealed class AuthServerAuthorization
    : OpenIddictEntityFrameworkCoreAuthorization<Guid, AuthServerApplication, AuthServerToken>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>OpenIddict's scope, owned by a tenant.</summary>
public sealed class AuthServerScope : OpenIddictEntityFrameworkCoreScope<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>OpenIddict's token entry (codes, refresh tokens), owned by a tenant.</summary>
public sealed class AuthServerToken
    : OpenIddictEntityFrameworkCoreToken<Guid, AuthServerApplication, AuthServerAuthorization>, ITenantOwned
{
    public Guid TenantId { get; set; }
}
