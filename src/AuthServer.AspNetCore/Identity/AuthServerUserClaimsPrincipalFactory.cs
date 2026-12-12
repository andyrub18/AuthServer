using System.Security.Claims;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Identity;

/// <summary>Adds the user's tenant and administrator flag to the session.</summary>
internal sealed class AuthServerUserClaimsPrincipalFactory(UserManager<User> userManager, IOptions<IdentityOptions> options)
    : UserClaimsPrincipalFactory<User>(userManager, options)
{
    protected override async Task<ClaimsIdentity> GenerateClaimsAsync(User user)
    {
        var identity = await base.GenerateClaimsAsync(user);
        identity.AddClaim(new Claim(AuthServerClaims.TenantId, user.TenantId.ToString()));

        if (user.IsAdministrator)
            identity.AddClaim(new Claim(AuthServerClaims.Administrator, "true"));

        return identity;
    }
}
