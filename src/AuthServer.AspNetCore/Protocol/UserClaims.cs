using System.Security.Claims;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Protocol;

internal static class UserClaims
{
    /// <summary>
    /// Kept in authorization codes and refresh tokens (never in tokens apps see). When a password changes,
    /// the stamp changes and older refresh tokens stop working.
    /// </summary>
    public const string SecurityStamp = "authserver_security_stamp";

    /// <summary>Sets the user's current identity claims, replacing any older values.</summary>
    public static async Task SetAsync(ClaimsIdentity identity, User user, UserManager<User> userManager)
    {
        identity
            .SetClaim(Claims.Subject, await userManager.GetUserIdAsync(user))
            .SetClaim(Claims.Email, user.Email)
            .SetClaim(Claims.Name, string.IsNullOrEmpty(user.FullName) ? user.Email : user.FullName)
            .SetClaim(Claims.GivenName, user.FirstName)
            .SetClaim(Claims.FamilyName, user.LastName)
            .SetClaim(Claims.PreferredUsername, user.UserName)
            .SetClaim(SecurityStamp, await userManager.GetSecurityStampAsync(user));

        identity.RemoveClaims(Claims.EmailVerified);
        identity.AddClaim(new Claim(Claims.EmailVerified, user.EmailConfirmed ? "true" : "false", ClaimValueTypes.Boolean));
    }
}
