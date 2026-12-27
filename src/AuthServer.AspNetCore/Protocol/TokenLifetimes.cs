using System.Security.Claims;
using AuthServer.Core.Tenancy;
using OpenIddict.Abstractions;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// How long the tokens issued to a user now last (ADR-0029). OpenIddict writes and checks each token's own expiry. This adds what it has
/// no option for: a maximum counted from the sign-in, and a limit made shorter since the token was issued.
/// </summary>
internal readonly record struct TokenLifetimes(TimeSpan AccessToken, TimeSpan RefreshToken)
{
    /// <summary>
    /// Null when <paramref name="presented"/>, the principal of a code or a refresh token, is past the tenant's limits of now: its
    /// sign-in is older than the maximum, or the refresh token has been unused for too long. Neither the refresh token nor the access
    /// token given in exchange outlives the maximum. (An ID token isn't concerned: it says who signed in, and opens nothing.)
    /// </summary>
    public static TokenLifetimes? For(ClaimsPrincipal presented, bool isRefresh, Lifetimes lifetimes, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(presented);
        ArgumentNullException.ThrowIfNull(lifetimes);

        // Tokens have whole seconds: less than one left is none. Without a sign-in time, nothing says how much is left.
        if (AuthenticationTime.Get(presented) is not { } signedInAt || signedInAt + lifetimes.RefreshTokenMax - now is not { TotalSeconds: >= 1 } left)
            return null;

        // Each use gives a new refresh token, so this one was issued at the last use.
        if (isRefresh && (presented.GetCreationDate() is not { } lastUsedAt || now >= lastUsedAt + lifetimes.RefreshTokenIdle))
            return null;

        return new(Shorter(lifetimes.AccessToken, left), Shorter(lifetimes.RefreshTokenIdle, left));
    }

    private static TimeSpan Shorter(TimeSpan one, TimeSpan other) => one < other ? one : other;
}
