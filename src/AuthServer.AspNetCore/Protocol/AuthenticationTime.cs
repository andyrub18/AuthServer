using System.Globalization;
using System.Security.Claims;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// When the user last entered their credentials (the OpenID Connect <c>auth_time</c> claim).
/// Stored in the session cookie at sign-in and carried over when the cookie is refreshed.
/// </summary>
internal static class AuthenticationTime
{
    public static Claim CreateClaim(DateTimeOffset time) =>
        new(Claims.AuthenticationTime, time.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64);

    public static DateTimeOffset? Get(ClaimsPrincipal? principal) =>
        long.TryParse(principal?.FindFirst(Claims.AuthenticationTime)?.Value, NumberStyles.None, CultureInfo.InvariantCulture, out var seconds)
            ? DateTimeOffset.FromUnixTimeSeconds(seconds)
            : null;

    /// <summary>Whether a client's <c>max_age</c> requires the user to sign in again.</summary>
    public static bool IsTooOld(DateTimeOffset? authenticationTime, long? maxAgeSeconds, DateTimeOffset now) =>
        maxAgeSeconds is { } maxAge && (authenticationTime is not { } time || now - time > TimeSpan.FromSeconds(maxAge));
}
