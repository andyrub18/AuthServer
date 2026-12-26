using System.Security.Claims;
using System.Text.Json;
using Microsoft.IdentityModel.JsonWebTokens;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// How a sign-in proved who the user is: the OpenID Connect <c>amr</c> claim, with RFC 8176's values (ADR-0002, ADR-0021). The
/// session cookie holds one claim per method; tokens hold one JSON array, as OpenID Connect writes it.
/// </summary>
internal static class AuthenticationMethods
{
    public const string Password = "pwd";
    public const string OneTimePassword = "otp";
    public const string MultipleFactors = "mfa";

    /// <summary>A password and a code from the authenticator app.</summary>
    public static IReadOnlyList<string> PasswordAndCode { get; } = [Password, OneTimePassword, MultipleFactors];

    /// <summary>A password and a recovery code: RFC 8176 has no value for the code.</summary>
    public static IReadOnlyList<string> PasswordAndRecoveryCode { get; } = [Password, MultipleFactors];

    /// <summary>The methods a principal carries, whether as one claim each or as one JSON array.</summary>
    public static IReadOnlyList<string> Of(ClaimsPrincipal? principal)
    {
        var methods = new List<string>();
        foreach (var claim in principal?.FindAll(Claims.AuthenticationMethodReference) ?? [])
        {
            if (claim.ValueType == JsonClaimValueTypes.JsonArray)
                methods.AddRange(JsonSerializer.Deserialize<string[]>(claim.Value) ?? []);
            else
                methods.Add(claim.Value);
        }

        return methods;
    }

    /// <summary>Whether the sign-in used a second factor (ADR-0021).</summary>
    public static bool IncludeSecondFactor(ClaimsPrincipal? principal) => Of(principal).Contains(MultipleFactors, StringComparer.Ordinal);

    /// <summary>
    /// Puts the methods into a token's identity as one claim holding a JSON array, which the token handler writes as an array, as
    /// OpenID Connect wants even for one method. OpenIddict's own setters refuse an array in one claim, and as one claim per method
    /// a single method would be written as a string.
    /// </summary>
    public static void SetOn(ClaimsIdentity identity, IReadOnlyList<string> methods)
    {
        ArgumentNullException.ThrowIfNull(identity);
        identity.RemoveClaims(Claims.AuthenticationMethodReference);
        if (methods.Count > 0)
            identity.AddClaim(new Claim(Claims.AuthenticationMethodReference, JsonSerializer.Serialize(methods), JsonClaimValueTypes.JsonArray));
    }

    /// <summary>One claim per method, for the session cookie.</summary>
    public static IEnumerable<Claim> ClaimsFor(IEnumerable<string> methods) =>
        methods.Select(method => new Claim(Claims.AuthenticationMethodReference, method));
}
