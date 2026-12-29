using System.Security.Claims;
using System.Text.Json;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Connections;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>What a provider's answer says of the person it signed in, once the answer itself was checked.</summary>
/// <param name="SecondFactor">The provider says that it asked for a second factor. Whether that counts is the connection's to say.</param>
internal sealed record UpstreamAnswer(ExternalIdentity Identity, bool SecondFactor);

/// <summary>
/// Reads the provider's claims (ADR-0030). An address counts only when the connection has its domain, and when the provider vouches for
/// it in the way of its kind.
/// </summary>
internal static class UpstreamClaims
{
    /// <summary>Entra ID's id for the person: the same for every app of the directory, where <c>sub</c> is each app's own.</summary>
    private const string EntraObjectId = "oid";

    /// <summary>Entra ID's optional word on whether the owner of the address's domain was verified.</summary>
    private const string EntraDomainOwnerVerified = "xms_edov";

    /// <summary>Google Workspace's domain, absent for a personal account.</summary>
    private const string GoogleHostedDomain = "hd";

    /// <param name="idToken">The claims of the checked ID token.</param>
    /// <param name="userInfo">The user info endpoint's answer, of the same person, for the kind that reads it.</param>
    /// <returns>Null when the provider doesn't say who it is.</returns>
    public static UpstreamAnswer? Read(ConnectionDetails connection, IEnumerable<Claim> idToken, JsonElement? userInfo = null)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(idToken);

        var claims = idToken.ToList();
        var subject = Single(claims, connection.Kind == ConnectionKind.Entra ? EntraObjectId : Claims.Subject);
        if (!CanBeSubject(subject))
            return null;

        var profile = Profile.From(claims);
        var other = userInfo is { ValueKind: JsonValueKind.Object } json ? Profile.From(json) : null;

        // The address and the word that vouches for it come from the same place, never one from each.
        var (email, verified) = profile.Email is null && other is not null ? (other.Email, other.EmailVerified) : (profile.Email, profile.EmailVerified);
        var vouched = connection.Kind switch
        {
            // The directory's own word is enough, unless it says that the domain isn't its own.
            ConnectionKind.Entra => !claims.Exists(claim => claim.Type == EntraDomainOwnerVerified)
                || Single(claims, EntraDomainOwnerVerified) is "1" || IsTrue(Single(claims, EntraDomainOwnerVerified)),
            // Google answers for the address only through the Workspace that has it.
            ConnectionKind.Google => verified && EmailDomain.Normalize(Single(claims, GoogleHostedDomain)) is { } hosted
                && connection.Domains.Contains(hosted, StringComparer.Ordinal),
            _ => verified,
        };

        var (first, last) = profile.Names ?? other?.Names ?? (null, null);
        return new UpstreamAnswer(
            new ExternalIdentity(subject!, vouched ? Trusted(connection, email) : null, first, last),
            claims.Exists(claim => claim.Type == Claims.AuthenticationMethodReference && claim.Value == AuthenticationMethods.MultipleFactors));
    }

    /// <summary>Whether this can be a provider's id for a person.</summary>
    internal static bool CanBeSubject(string? subject) =>
        !string.IsNullOrWhiteSpace(subject) && subject.Length <= ExternalLoginService.MaxSubjectLength && !subject.Any(char.IsControl);

    /// <summary>An address that the provider vouches for, when it's one that the connection's provider answers for; else null.</summary>
    internal static string? Trusted(ConnectionDetails connection, string? email) => IsPlain(email) && connection.Serves(email) ? email : null;

    // Letters that only look like others, or become them in another case, could name someone else's account here.
    private static bool IsPlain(string? email) => email is not null && email.All(character => character is > ' ' and < (char)127);

    // A claim given twice says nothing.
    private static string? Single(List<Claim> claims, string type) => claims.FindAll(claim => claim.Type == type) is [var claim] ? claim.Value : null;

    private static bool IsTrue(string? value) => bool.TryParse(value, out var parsed) && parsed;

    private sealed record Profile(string? Email, bool EmailVerified, string? FirstName, string? LastName, string? FullName)
    {
        /// <summary>
        /// The first and last names; when the provider gives only a full one, as Entra does by default, it's cut at its last space, as
        /// Keycloak does.
        /// </summary>
        public (string? First, string? Last)? Names
        {
            get
            {
                if (!string.IsNullOrWhiteSpace(FirstName) || !string.IsNullOrWhiteSpace(LastName))
                    return (FirstName, LastName);
                if (FullName?.Trim() is not { Length: > 0 } full)
                    return null;
                var space = full.LastIndexOf(' ');
                return space < 0 ? (full, null) : (full[..space], full[(space + 1)..]);
            }
        }

        public static Profile From(List<Claim> claims) => new(
            Single(claims, Claims.Email), IsTrue(Single(claims, Claims.EmailVerified)), Single(claims, Claims.GivenName),
            Single(claims, Claims.FamilyName), Single(claims, Claims.Name));

        public static Profile From(JsonElement json) => new(
            Text(json, Claims.Email), IsTrue(Text(json, Claims.EmailVerified)), Text(json, Claims.GivenName), Text(json, Claims.FamilyName),
            Text(json, Claims.Name));

        private static string? Text(JsonElement json, string name) => !json.TryGetProperty(name, out var value) ? null : value.ValueKind switch
        {
            JsonValueKind.String => value.GetString(),
            JsonValueKind.True => "true",
            _ => null,
        };

        /// <summary>Nothing of it: all of it is personal.</summary>
        public override string ToString() => nameof(Profile);
    }
}
