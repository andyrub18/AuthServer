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

    /// <summary>The language for the user's pages and emails, as a BCP 47 tag (<c>fr</c>, <c>ht</c>, <c>en</c>). Null: the tenant's default.</summary>
    public string? Language { get; set; }

    /// <summary>When the user was disabled: they can't sign in, and their sessions, refresh tokens and links ended then. Null: not disabled.</summary>
    public DateTimeOffset? DisabledAt { get; set; }

    /// <summary>
    /// An administrator or a product's back end requires a second factor of this user (ADR-0028), whatever the tenant's
    /// <see cref="Tenant.Mfa"/>. False doesn't exempt them from the tenant's: ask <see cref="MfaRequirement"/>, never this alone.
    /// </summary>
    public bool MfaRequired { get; set; }

    /// <summary>
    /// Wrong passwords in a row (ADR-0024), across lockouts: only the right password, or a link that sets a new one, puts it back to
    /// zero. Wrong codes don't count here.
    /// </summary>
    public int FailedPasswords { get; set; }

    /// <summary>Too many wrong passwords in a row: the right one is refused too, until a link sets a new one (ADR-0024).</summary>
    public bool IsPasswordBlocked => FailedPasswords >= PasswordRules.MaxFailures;

    /// <summary>
    /// When the user was erased (ADR-0007): their personal data is gone, and the row only holds their id, so it is never reused.
    /// A named query filter hides erased users from every query. Null: not erased.
    /// </summary>
    public DateTimeOffset? DeletedAt { get; set; }

    /// <summary>
    /// Whether the user has a link to an identity provider (ADR-0030), so they can sign in without a password. Kept with the links, by
    /// <see cref="Connections.ExternalLoginService"/> and the deletion of a connection: never set it anywhere else.
    /// </summary>
    public bool HasExternalLogin { get; set; }

    public string FullName => $"{FirstName} {LastName}".Trim();

    /// <summary>
    /// Derived, never stored: disabled, else invited until the user has a password or a link to an identity provider (ADR-0030), else
    /// active.
    /// </summary>
    public UserStatus Status =>
        DisabledAt is not null ? UserStatus.Disabled
        : PasswordHash is null && !HasExternalLogin ? UserStatus.Invited
        : UserStatus.Active;
}

public enum UserStatus
{
    /// <summary>No way to sign in yet, neither a password nor a link to an identity provider: waiting for the user to follow their invitation.</summary>
    Invited,

    Active,

    /// <summary>Refused at sign-in until enabled again.</summary>
    Disabled,
}

/// <summary>Identity's user claim, owned by the user's tenant.</summary>
public sealed class UserClaim : IdentityUserClaim<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>Identity's external login, owned by the user's tenant. Unused: <see cref="Connections.ExternalLogin"/> has AuthServer's (ADR-0030).</summary>
public sealed class UserLogin : IdentityUserLogin<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}

/// <summary>Identity's user token (authenticator keys, recovery codes), owned by the user's tenant.</summary>
public sealed class UserToken : IdentityUserToken<Guid>, ITenantOwned
{
    public Guid TenantId { get; set; }
}
