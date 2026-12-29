using AuthServer.Core.Connections;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>
/// Takes a SAML connection's settings from its provider's metadata document (ADR-0034), for the console and the admin API. The rest is
/// <see cref="ConnectionService"/>'s to check, as when they are typed.
/// </summary>
internal static class SamlSettings
{
    private const string NotBoth = "Give the provider's metadata document, or its settings one by one, not both.";

    /// <summary>The new connection with the document's issuer, sign-in address and certificates; as it is without a document.</summary>
    /// <returns>Null when the document can't be used, with why in <paramref name="error"/>.</returns>
    public static ConnectionInput? Fill(ConnectionInput input, string? metadata, out string? error)
    {
        ArgumentNullException.ThrowIfNull(input);

        error = null;
        if (metadata is null)
            return input;
        if (input.Kind is not ConnectionKind.Saml)
            error = "Only a SAML connection is made from a metadata document.";
        else if (input.Issuer is not null || input.SignInUrl is not null || input.Certificates is not null)
            error = NotBoth;
        return error is null && SamlProtocol.ReadMetadata(metadata, out error) is { } provider
            ? input with { Issuer = provider.Issuer, SignInUrl = provider.SignInUrl, Certificates = provider.Certificates }
            : null;
    }

    /// <summary>
    /// The changes with the document's sign-in address and certificates, for a connection to the same provider; as they are without a
    /// document.
    /// </summary>
    /// <returns>Null when the document can't be used, with why in <paramref name="error"/>.</returns>
    public static ConnectionChanges? Fill(ConnectionChanges changes, string? metadata, out string? error)
    {
        ArgumentNullException.ThrowIfNull(changes);

        error = null;
        if (metadata is null)
            return changes;
        if (changes.SignInUrl is not null || changes.Certificates is not null)
            error = NotBoth;
        return error is null && SamlProtocol.ReadMetadata(metadata, out error) is { } provider
            ? changes with { ExpectedIssuer = provider.Issuer, SignInUrl = provider.SignInUrl, Certificates = provider.Certificates }
            : null;
    }
}
