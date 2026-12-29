using AuthServer.Core.Connections;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>
/// Reads what a SAML provider says of the person (ADR-0034), once its answer was checked. SAML has no word for "this address was
/// verified": the provider's own is enough, for the connection's domains alone.
/// </summary>
internal static class SamlClaims
{
    private const string TransientFormat = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    private const string EmailFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";
    private const string Schema = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/";

    // Entra ID's and AD FS's attribute of the methods used, and its value for more than one.
    private const string Methods = "http://schemas.microsoft.com/claims/authnmethodsreferences";
    private const string MultipleMethods = "http://schemas.microsoft.com/claims/multipleauthn";

    // The authentication context that universities' federations agreed on.
    private const string RefedsMfa = "https://refeds.org/profile/mfa";

    // The names that providers give these attributes, the first one present wins. The README lists them.
    private static readonly string[] Email = [Schema + "emailaddress", "email", "mail", "urn:oid:0.9.2342.19200300.100.1.3"];
    private static readonly string[] FirstName = [Schema + "givenname", "givenName", "firstName", "urn:oid:2.5.4.42"];
    private static readonly string[] LastName = [Schema + "surname", "surname", "lastName", "sn", "urn:oid:2.5.4.4"];

    /// <returns>Null when the provider doesn't say who it is, or only with a name that is new at each sign-in.</returns>
    public static UpstreamAnswer? Read(ConnectionDetails connection, SamlAssertion assertion)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(assertion);

        var subject = connection.SubjectAttribute is { } attribute
            ? Single(assertion, attribute)
            : assertion.NameIdFormat == TransientFormat ? null : assertion.NameId;
        if (!UpstreamClaims.CanBeSubject(subject))
            return null;

        var email = Email.Any(name => Has(assertion, name))
            ? First(assertion, Email)
            : assertion.NameIdFormat == EmailFormat ? assertion.NameId : null;
        return new UpstreamAnswer(
            new ExternalIdentity(subject!, UpstreamClaims.Trusted(connection, email), First(assertion, FirstName), First(assertion, LastName)),
            assertion.Contexts.Contains(RefedsMfa) || assertion.Attributes.Contains(KeyValuePair.Create(Methods, MultipleMethods)));
    }

    // The first of the names that is there says it all: when it says nothing clear, the next ones aren't asked.
    private static string? First(SamlAssertion assertion, string[] names) =>
        names.FirstOrDefault(name => Has(assertion, name)) is { } name ? Single(assertion, name) : null;

    private static bool Has(SamlAssertion assertion, string name) => assertion.Attributes.Any(attribute => attribute.Key == name);

    // An attribute given twice says nothing.
    private static string? Single(SamlAssertion assertion, string name) =>
        assertion.Attributes.Where(attribute => attribute.Key == name).ToList() is [var attribute] ? attribute.Value : null;
}
