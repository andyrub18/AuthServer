using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>Decides which tokens each claim goes into, based on the scopes the user granted.</summary>
internal static class ClaimDestinations
{
    public static IEnumerable<string> For(Claim claim)
    {
        var identity = claim.Subject;

        switch (claim.Type)
        {
            case Claims.Subject:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                yield break;

            // The server-side session (ADR-0002), for logout later, and how the user signed in (ADR-0021): in ID tokens only,
            // where OpenID Connect puts amr.
            case Claims.AuthenticationTime or ServerSessions.SessionIdClaim or Claims.AuthenticationMethodReference:
                yield return Destinations.IdentityToken;
                yield break;

            case Claims.Name or Claims.GivenName or Claims.FamilyName or Claims.PreferredUsername
                when identity?.HasScope(Scopes.Profile) is true:
            case Claims.Email or Claims.EmailVerified
                when identity?.HasScope(Scopes.Email) is true:
                yield return Destinations.AccessToken;
                yield return Destinations.IdentityToken;
                yield break;

            // Anything else, such as the security stamp, never leaves the server.
            default:
                yield break;
        }
    }
}
