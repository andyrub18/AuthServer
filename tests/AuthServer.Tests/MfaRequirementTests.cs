using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;

namespace AuthServer.Tests;

/// <summary>ADR-0028: a user needs a second factor when their tenant requires one of everyone, or when it's required of them.</summary>
public sealed class MfaRequirementTests
{
    [Theory]
    [InlineData(MfaPolicy.Optional, false, false)]
    [InlineData(MfaPolicy.Optional, true, true)]
    [InlineData(MfaPolicy.Required, false, true)]
    [InlineData(MfaPolicy.Required, true, true)]
    public void A_requirement_of_the_tenant_or_of_the_user_is_enough(MfaPolicy tenantPolicy, bool userRequirement, bool applies)
    {
        var tenant = new CurrentTenant(Guid.CreateVersion7(), "acme", "Acme", SignUpMode.Closed) { Mfa = tenantPolicy };

        Assert.Equal(applies, MfaRequirement.AppliesTo(tenant, new User { MfaRequired = userRequirement }));
        Assert.Equal(applies, MfaRequirement.AppliesTo(tenant, userRequirement));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Without_a_tenant_the_user_s_own_requirement_still_holds(bool userRequirement) =>
        Assert.Equal(userRequirement, MfaRequirement.AppliesTo(null, new User { MfaRequired = userRequirement }));
}
