using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Users;

/// <summary>
/// Whether a user needs a second factor here: the one place that says so (ADR-0028). Sign-in, setting up an app at sign-in, the
/// session cookie's validation, the token endpoint and removing an app or a passkey all ask it. A tenant's <see cref="Tenant.Mfa"/>
/// read alone would let through the users whose own requirement it is.
/// </summary>
public static class MfaRequirement
{
    /// <summary>Whether the tenant requires one of every user (ADR-0021), or this user has a requirement of their own.</summary>
    /// <param name="tenant">The current tenant. Null doesn't lift the user's own requirement.</param>
    /// <param name="user">The user as stored now: a decision that must not miss a change reads them while holding their row.</param>
    public static bool AppliesTo(CurrentTenant? tenant, User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return AppliesTo(tenant, user.MfaRequired);
    }

    /// <summary>As <see cref="AppliesTo(CurrentTenant?, User)"/>, for a caller that read only the user's <see cref="User.MfaRequired"/>.</summary>
    public static bool AppliesTo(CurrentTenant? tenant, bool userRequirement) => userRequirement || tenant?.Mfa == MfaPolicy.Required;
}
