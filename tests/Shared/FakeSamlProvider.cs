using System.Globalization;
using System.IO.Compression;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Text;
using System.Web;
using System.Xml;

namespace AuthServer.Testing;

/// <summary>What AuthServer asked of a SAML provider, as the provider reads it from the browser's address.</summary>
public sealed record SamlAsk(string RequestId, string RelayState, string EntityId, string AcsUrl, bool Fresh, string Xml);

/// <summary>Which parts of an answer a provider signs.</summary>
public enum SamlSigned
{
    Nothing,
    Assertion,
    Response,
    Both,
}

/// <summary>
/// What a SAML provider answers about someone (ADR-0034): right by default. A test spoils one member to check its refusal, as with
/// <see cref="SoftPasskey"/>.
/// </summary>
public sealed record SamlAnswer(string NameId, params IReadOnlyList<(string Name, string Value)> Attributes)
{
    public string NameIdFormat { get; init; } = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent";

    public string Context { get; init; } = "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport";

    public SamlSigned Signed { get; init; } = SamlSigned.Assertion;

    /// <summary>Signed with a key of someone else's.</summary>
    public bool ForgedKey { get; init; }

    public string SignatureMethod { get; init; } = SignedXml.XmlDsigRSASHA256Url;

    public string DigestMethod { get; init; } = SignedXml.XmlDsigSHA256Url;

    /// <summary>Null for the connection's own.</summary>
    public string? Audience { get; init; }

    public bool NoAudience { get; init; }

    public bool NoConditions { get; init; }

    /// <summary>In minutes from now, as the times after it.</summary>
    public int NotBefore { get; init; } = -5;

    public int NotOnOrAfter { get; init; } = 60;

    public string Method { get; init; } = "urn:oasis:names:tc:SAML:2.0:cm:bearer";

    public string? Recipient { get; init; }

    /// <summary>The request that the signed part says it answers: null for the one asked, empty for none.</summary>
    public string? InResponseTo { get; init; }

    public int? ConfirmationEnds { get; init; } = 5;

    /// <summary>The issuer inside the assertion; null for the provider's own.</summary>
    public string? AssertionIssuer { get; init; }

    /// <summary>The issuer of the response around it: null for the provider's own, empty for none.</summary>
    public string? ResponseIssuer { get; init; }

    public string Status { get; init; } = "Success";

    /// <summary>The more precise status inside the first one.</summary>
    public string? InnerStatus { get; init; }

    public bool NoAssertion { get; init; }

    /// <summary>Changes the document's text once it's signed.</summary>
    public Func<string, string>? Tamper { get; init; }

    public override string ToString() => nameof(SamlAnswer);
}

/// <summary>A SAML 2.0 identity provider, with keys made in memory.</summary>
/// <param name="certificate">What it signs with, when tests share one: a key is slow to make. Else a new one.</param>
public sealed class FakeSamlProvider(string issuer, X509Certificate2? certificate = null)
{
    public const string AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    public const string ProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string StatusPrefix = "urn:oasis:names:tc:SAML:2.0:status:";

    // Slow to make: one for everyone who only needs a key that isn't the provider's.
    private static readonly X509Certificate2 Someone = NewCertificate();

    public string Issuer { get; } = issuer;

    /// <summary>With a query of its own, as Google's has.</summary>
    public string SignInUrl { get; } = $"https://saml.example.test/sso?idp={Guid.NewGuid():N}";

    /// <summary>What it signs with now. A provider that changes its certificate gets another.</summary>
    public X509Certificate2 Certificate { get; set; } = certificate ?? NewCertificate();

    public string Pem => Certificate.ExportCertificatePem();

    public static X509Certificate2 NewCertificate(int bits = 2048, int endsInDays = 365)
    {
        using var key = RSA.Create(bits);
        return new CertificateRequest("CN=saml.example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-400), DateTimeOffset.UtcNow.AddDays(endsInDays));
    }

    /// <summary>Its metadata document.</summary>
    public string Metadata(string binding = "HTTP-Redirect", params IReadOnlyList<X509Certificate2> certificates) => $"""
        <?xml version="1.0" encoding="UTF-8"?>
        <md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="{SignedXml.XmlDsigNamespaceUrl}" entityID="{Text(Issuer)}">
          <md:IDPSSODescriptor WantAuthnRequestsSigned="true" protocolSupportEnumeration="{ProtocolNamespace}">
            {string.Concat((certificates.Count == 0 ? [Certificate] : certificates).Select(certificate => $"""
            <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{Convert.ToBase64String(certificate.RawData)}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
            """))}
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://saml.example.test/by-post"/>
            <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:{binding}" Location="{Text(SignInUrl)}"/>
          </md:IDPSSODescriptor>
        </md:EntityDescriptor>
        """;

    /// <summary>Reads the request in the address that a browser was sent to.</summary>
    public static SamlAsk Read(Uri address)
    {
        ArgumentNullException.ThrowIfNull(address);

        var query = HttpUtility.ParseQueryString(address.Query);
        using var compressed = new MemoryStream(Convert.FromBase64String(query["SAMLRequest"]!));
        using var inflated = new StreamReader(new DeflateStream(compressed, CompressionMode.Decompress), Encoding.UTF8);
        var xml = inflated.ReadToEnd();
        var document = new XmlDocument();
        document.LoadXml(xml);
        var request = document.DocumentElement!;
        return new SamlAsk(
            request.GetAttribute("ID"), query["RelayState"]!, request["Issuer", AssertionNamespace]!.InnerText,
            request.GetAttribute("AssertionConsumerServiceURL"), request.GetAttribute("ForceAuthn") == "true", xml);
    }

    /// <summary>The form's <c>SAMLResponse</c>.</summary>
    public string Answer(SamlAsk ask, SamlAnswer answer)
    {
        ArgumentNullException.ThrowIfNull(answer);

        var document = Response(ask, answer);
        if (answer.Signed is SamlSigned.Assertion or SamlSigned.Both && !answer.NoAssertion)
            Sign(document, AssertionOf(document), answer);
        if (answer.Signed is SamlSigned.Response or SamlSigned.Both)
            Sign(document, document.DocumentElement!, answer);
        return Encode(answer.Tamper?.Invoke(document.OuterXml) ?? document.OuterXml);
    }

    public static string Encode(string xml) => Convert.ToBase64String(Encoding.UTF8.GetBytes(xml));

    /// <summary>The answer, not signed yet.</summary>
    /// <param name="assertions">Instead of the answer's own.</param>
    public XmlDocument Response(SamlAsk ask, SamlAnswer answer, string? assertions = null)
    {
        ArgumentNullException.ThrowIfNull(ask);
        ArgumentNullException.ThrowIfNull(answer);

        var inner = answer.InnerStatus is null ? "" : $"<samlp:StatusCode Value=\"{StatusPrefix}{answer.InnerStatus}\"/>";
        var issuer = answer.ResponseIssuer is "" ? "" : $"<saml:Issuer xmlns:saml=\"{AssertionNamespace}\">{Text(answer.ResponseIssuer ?? Issuer)}</saml:Issuer>";
        var document = new XmlDocument { PreserveWhitespace = true };
        document.LoadXml(
            $"<samlp:Response xmlns:samlp=\"{ProtocolNamespace}\" ID=\"_response\" Version=\"2.0\" IssueInstant=\"{In(0)}\" Destination=\"{ask.AcsUrl}\" "
            + $"InResponseTo=\"{ask.RequestId}\">{issuer}<samlp:Status><samlp:StatusCode Value=\"{StatusPrefix}{answer.Status}\">{inner}</samlp:StatusCode>"
            + $"</samlp:Status>{(answer.NoAssertion ? "" : assertions ?? Assertion(ask, answer))}</samlp:Response>");
        return document;
    }

    public string Assertion(SamlAsk ask, SamlAnswer answer, string id = "_assertion")
    {
        ArgumentNullException.ThrowIfNull(ask);
        ArgumentNullException.ThrowIfNull(answer);

        var answered = answer.InResponseTo is "" ? "" : $" InResponseTo=\"{answer.InResponseTo ?? ask.RequestId}\"";
        var ends = answer.ConfirmationEnds is { } minutes ? $" NotOnOrAfter=\"{In(minutes)}\"" : "";
        var audience = answer.NoAudience
            ? ""
            : $"<saml:AudienceRestriction><saml:Audience>{answer.Audience ?? ask.EntityId}</saml:Audience></saml:AudienceRestriction>";
        var conditions = answer.NoConditions
            ? ""
            : $"<saml:Conditions NotBefore=\"{In(answer.NotBefore)}\" NotOnOrAfter=\"{In(answer.NotOnOrAfter)}\">{audience}</saml:Conditions>";
        var attributes = string.Concat(answer.Attributes.GroupBy(attribute => attribute.Name).Select(named =>
            $"<saml:Attribute Name=\"{named.Key}\">{string.Concat(named.Select(value => $"<saml:AttributeValue>{Text(value.Value)}</saml:AttributeValue>"))}</saml:Attribute>"));
        return
            $"<saml:Assertion xmlns:saml=\"{AssertionNamespace}\" ID=\"{id}\" Version=\"2.0\" IssueInstant=\"{In(0)}\">"
            + $"<saml:Issuer>{Text(answer.AssertionIssuer ?? Issuer)}</saml:Issuer><saml:Subject><saml:NameID Format=\"{answer.NameIdFormat}\">{answer.NameId}</saml:NameID>"
            + $"<saml:SubjectConfirmation Method=\"{answer.Method}\"><saml:SubjectConfirmationData{answered}{ends} Recipient=\"{answer.Recipient ?? ask.AcsUrl}\"/>"
            + $"</saml:SubjectConfirmation></saml:Subject>{conditions}<saml:AuthnStatement AuthnInstant=\"{In(0)}\" SessionIndex=\"_session\"><saml:AuthnContext>"
            + $"<saml:AuthnContextClassRef>{answer.Context}</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
            + $"{(attributes.Length == 0 ? "" : $"<saml:AttributeStatement>{attributes}</saml:AttributeStatement>")}</saml:Assertion>";
    }

    public static XmlElement AssertionOf(XmlDocument document)
    {
        ArgumentNullException.ThrowIfNull(document);
        return (XmlElement)document.GetElementsByTagName("Assertion", AssertionNamespace)[0]!;
    }

    /// <summary>Signs one element of the document, as providers do: after its issuer.</summary>
    public void Sign(XmlDocument document, XmlElement element, SamlAnswer how)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(element);
        ArgumentNullException.ThrowIfNull(how);

        var certificate = how.ForgedKey ? Someone : Certificate;
        using var key = certificate.GetRSAPrivateKey();
        var signed = new SignedXml(element) { SigningKey = key };
        signed.SignedInfo!.SignatureMethod = how.SignatureMethod;
        signed.SignedInfo.CanonicalizationMethod = SignedXml.XmlDsigExcC14NTransformUrl;
        var reference = new Reference("#" + element.GetAttribute("ID")) { DigestMethod = how.DigestMethod };
        reference.AddTransform(new XmlDsigEnvelopedSignatureTransform());
        reference.AddTransform(new XmlDsigExcC14NTransform());
        signed.AddReference(reference);
        signed.KeyInfo = new KeyInfo();
        signed.KeyInfo.AddClause(new KeyInfoX509Data(certificate));
        signed.ComputeSignature();
        element.InsertAfter(document.ImportNode(signed.GetXml(), deep: true), element["Issuer", AssertionNamespace]);
    }

    private static string In(int minutes) => DateTime.UtcNow.AddMinutes(minutes).ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

    private static string Text(string value) => SecurityElement.Escape(value);
}
