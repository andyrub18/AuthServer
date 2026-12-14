using System.Collections.Immutable;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// External consent (ADR-0005). A client whose consent type is external gets a user's tokens only while a valid permanent authorization
/// records the user's consent to the scopes. Something outside sign-in records and withdraws it. The authorization endpoint checks it
/// before issuing a code, and the token endpoint before redeeming a code or a refresh token. Tokens never hang off it: each sign-in is
/// its own ad-hoc grant.
/// </summary>
internal static class ExternalConsent
{
    public static async Task<bool> IsRecordedAsync(
        IOpenIddictAuthorizationManager authorizations, string userId, string applicationId, ImmutableArray<string> scopes,
        CancellationToken cancellationToken)
    {
        await foreach (var _ in authorizations.FindAsync(
            userId, applicationId, Statuses.Valid, AuthorizationTypes.Permanent, scopes, cancellationToken))
        {
            return true;
        }

        return false;
    }
}
