using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Core.Users;

/// <summary>A person who can sign in, in one tenant. The same email in two tenants is two users.</summary>
public class User : IdentityUser<Guid>, ITenantOwned
{
    public User() => Id = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public string FirstName { get; set; } = string.Empty;

    public string LastName { get; set; } = string.Empty;

    /// <summary>
    /// Administers the user's tenant in AuthServer's console. In the system tenant, an administrator is an operator.
    /// Apps never see it: what users may do in an app is the app's business.
    /// </summary>
    public bool IsAdministrator { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public string FullName => $"{FirstName} {LastName}".Trim();
}

/// <summary>Identity's user claim, owned by the user's tenant.</summary>
public sealed class UserClaim : IdentityUserClaim<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>Identity's external login, owned by the user's tenant.</summary>
public sealed class UserLogin : IdentityUserLogin<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>Identity's user token (authenticator keys, recovery codes), owned by the user's tenant.</summary>
public sealed class UserToken : IdentityUserToken<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}
