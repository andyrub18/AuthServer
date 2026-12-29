using System.Collections.Specialized;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.ServiceModel.Security;
using System.Text;
using System.Xml;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Connections;
using ITfoxtec.Identity.Saml2;
using ITfoxtec.Identity.Saml2.Schemas;
using ITfoxtec.Identity.Saml2.Schemas.Metadata;
using Microsoft.AspNetCore.Http;
using Microsoft.IdentityModel.Tokens.Saml2;
using SamlForm = ITfoxtec.Identity.Saml2.Http.HttpRequest;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>What a customer registers at their SAML provider, for one connection (ADR-0034).</summary>
/// <param name="EntityId">AuthServer's name there, and the audience of every answer. Its metadata document is at this address.</param>
/// <param name="AcsUrl">Where the browser posts the provider's answer.</param>
internal sealed record SamlAddresses(string EntityId, string AcsUrl)
{
    /// <summary>One pair for each connection: an answer meant for one is refused by every other, even when one provider signs for both.</summary>
    public static SamlAddresses Of(HttpContext context, string tenantSlug, Uri? publicOrigin, Guid connectionId)
    {
        ArgumentNullException.ThrowIfNull(context);
        var root = TenantPaths.PublicRoot(context.Request, tenantSlug, publicOrigin) + Path(connectionId);
        return new SamlAddresses(root + "/metadata", root + "/acs");
    }

    /// <summary>A connection's own path, under its tenant's root.</summary>
    public static string Path(Guid connectionId) => $"/connect/upstream/{connectionId}";
}

/// <summary>What a provider's metadata document says of it: the settings of a connection that can also be typed.</summary>
internal sealed record SamlProviderMetadata(string Issuer, string SignInUrl, IReadOnlyList<string> Certificates);

/// <summary>What a checked assertion says of the person. <see cref="SamlClaims"/> says what it's worth.</summary>
/// <param name="Attributes">Each value apart: an attribute with two values is here twice.</param>
/// <param name="Contexts">How they signed in, as SAML names it.</param>
internal sealed record SamlAssertion(
    string? NameId, string? NameIdFormat, IReadOnlyList<KeyValuePair<string, string>> Attributes, IReadOnlyList<string> Contexts)
{
    /// <summary>Nothing of it: all of it is personal.</summary>
    public override string ToString() => nameof(SamlAssertion);
}

/// <summary>How reading an answer went.</summary>
/// <param name="Assertion">Null when the answer was refused.</param>
/// <param name="Refusal">Why it was refused, for the log: a fixed word or an exception's type, never the provider's text.</param>
/// <param name="Status">The status that the provider gave instead of an answer, when it's one of SAML's own.</param>
internal sealed record SamlReading(SamlAssertion? Assertion, string? Refusal = null, string? Status = null);

/// <summary>
/// SAML 2.0's documents, through ITfoxtec.Identity.Saml2 (ADR-0034): the only class that uses it. The library writes the request, reads the
/// answer and verifies its signature. What it leaves to its caller is compared here, on the assertion that it verified: never a value from
/// the unsigned part of an answer, but that it reports a failure.
/// </summary>
/// <remarks>The library's exceptions can quote the provider's text, so none leaves this class.</remarks>
internal static class SamlProtocol
{
    /// <summary>The longest answer or metadata document read, in characters.</summary>
    public const int MaxLength = 256 * 1024;

    // A real answer has about a dozen levels. The library's time grows with the square of the depth: 100,000 of them take it ten seconds.
    private const int MaxDepth = 64;

    // A real one has about twenty: those of an element and of all those around it, the names they declare included. The library copies each
    // name in scope one by one, looking through all of them: 9,000 take it three seconds, and more for each certificate.
    private const int MaxAttributesInScope = 64;

    private const string AssertionNamespace = "urn:oasis:names:tc:SAML:2.0:assertion";
    private const string ProtocolNamespace = "urn:oasis:names:tc:SAML:2.0:protocol";
    private const string MetadataNamespace = "urn:oasis:names:tc:SAML:2.0:metadata";
    private const string Bearer = "urn:oasis:names:tc:SAML:2.0:cm:bearer";
    private const string StatusPrefix = "urn:oasis:names:tc:SAML:2.0:status:";

    private static readonly string[] Signatures =
        [SignedXml.XmlDsigRSASHA256Url, SignedXml.XmlDsigRSASHA384Url, SignedXml.XmlDsigRSASHA512Url];

    private static readonly HashSet<string> Digests = new(StringComparer.Ordinal)
    {
        SignedXml.XmlDsigSHA256Url, SignedXml.XmlDsigSHA384Url, SignedXml.XmlDsigSHA512Url,
    };

    /// <summary>
    /// The address that asks the provider to sign someone in. It names nobody and asks for no kind of name, which some providers refuse.
    /// </summary>
    /// <param name="fresh">Whether the provider must ask the person again, even if they are signed in there.</param>
    public static string SignInAddress(ConnectionDetails connection, SamlAddresses ours, string requestId, bool fresh)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(ours);

        var request = new Saml2AuthnRequest(Settings(connection, ours, []))
        {
            IdAsString = requestId,
            AssertionConsumerServiceUrl = new Uri(ours.AcsUrl),
            ProtocolBinding = ProtocolBindings.HttpPost,
            ForceAuthn = fresh ? true : null,
        };
        var binding = new Saml2RedirectBinding { RelayState = requestId };
        binding.Bind(request);
        return binding.RedirectLocation.AbsoluteUri;
    }

    /// <summary>AuthServer's metadata document for a connection, which the provider reads or the customer uploads there.</summary>
    public static string Metadata(SamlAddresses ours)
    {
        ArgumentNullException.ThrowIfNull(ours);
        return new EntityDescriptor(new Saml2Configuration { Issuer = ours.EntityId }, signMetadata: false)
        {
            SPSsoDescriptor = new SPSsoDescriptor
            {
                AuthnRequestsSigned = false,
                WantAssertionsSigned = true,
                AssertionConsumerServices =
                    [new AssertionConsumerService { Binding = ProtocolBindings.HttpPost, Location = new Uri(ours.AcsUrl), IsDefault = true }],
            },
        }.ToXmlDocument().OuterXml;
    }

    /// <summary>Reads the metadata document that an administrator got from the provider. Their word is what makes it true: its own signature isn't checked.</summary>
    /// <param name="error">Why it can't be used, without the document's text.</param>
    public static SamlProviderMetadata? ReadMetadata(string xml, out string? error)
    {
        ArgumentNullException.ThrowIfNull(xml);

        if (xml.Length > MaxLength)
        {
            error = "The metadata document is too long.";
            return null;
        }

        try
        {
            if (Scan(xml, "EntityDescriptor", MetadataNamespace) != 1)
            {
                error = "The metadata document must describe one provider, and only one.";
                return null;
            }

            var provider = new EntityDescriptor().ReadIdPSsoDescriptor(xml);
            var signInUrl = provider.IdPSsoDescriptor?.SingleSignOnServices
                .FirstOrDefault(service => service.Binding == ProtocolBindings.HttpRedirect)?.Location?.OriginalString;
            var certificates = provider.IdPSsoDescriptor?.SigningCertificates.Select(certificate => Convert.ToBase64String(certificate.RawData)).ToList();
            error = (provider.EntityId, signInUrl, certificates) switch
            {
                (null or "", _, _) or (_, _, null) => "The metadata document describes no identity provider.",
                (_, null or "", _) => "The provider's metadata has no sign-in address for the HTTP-Redirect binding, the one that is used here.",
                (_, _, { Count: 0 }) => "The provider's metadata has no signing certificate.",
                _ => null,
            };
            return error is null ? new SamlProviderMetadata(provider.EntityId!, signInUrl!, certificates!) : null;
        }
        catch (Exception)
        {
            // Typed by an administrator: the page says so, and there's nothing to look for in a log.
            error = "This isn't a SAML metadata document.";
            return null;
        }
    }

    /// <summary>Reads and checks an answer to <paramref name="requestId"/>.</summary>
    /// <param name="posted">The form's <c>SAMLResponse</c>.</param>
    public static SamlReading Read(ConnectionDetails connection, SamlAddresses ours, string posted, string requestId, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(ours);
        ArgumentException.ThrowIfNullOrEmpty(requestId);

        if (string.IsNullOrEmpty(posted))
            return new SamlReading(null, "NoAnswer");
        if (posted.Length > MaxLength)
            return new SamlReading(null, "TooLong");

        var certificates = connection.Certificates.Select(data => X509CertificateLoader.LoadCertificate(Convert.FromBase64String(data))).ToList();
        try
        {
            // The same text that the library gets: it decodes the same way. No DTD, and few levels, before it reads anything.
            var xml = Encoding.UTF8.GetString(Convert.FromBase64String(posted));
            if (Scan(xml, "EncryptedAssertion", AssertionNamespace) > 0)
                return new SamlReading(null, "EncryptedAssertion");

            var settings = Settings(connection, ours, certificates);
            var response = new Saml2AuthnResponse(settings);
            try
            {
                new Saml2PostBinding().Unbind(FormOf(posted), response);
            }
            catch (Exception exception)
            {
                // An answer without an assertion says why: that alone is read without a signature.
                return new SamlReading(null, exception.GetBaseException().GetType().Name, FailureStatus(posted, settings));
            }

            // The library takes an assertion only from an answer that says it succeeded, and leaves it out without a word otherwise.
            if (response.Status is not Saml2StatusCodes.Success || response.Saml2SecurityToken is null)
                return new SamlReading(null, "NoSuccess", StatusOf(response));

            return Mismatch(response, connection, ours, requestId, now) is { } mismatch
                ? new SamlReading(null, mismatch)
                : new SamlReading(Said(response.Saml2SecurityToken.Assertion));
        }
        catch (Exception exception)
        {
            return new SamlReading(null, exception.GetBaseException().GetType().Name);
        }
        finally
        {
            certificates.ForEach(certificate => certificate.Dispose());
        }
    }

    // What the library leaves to its caller, on the assertion that it verified. The signed confirmation is what ties the answer to this
    // connection's address, to this browser's request and to now: the same words on the response around it may be unsigned.
    private static string? Mismatch(Saml2AuthnResponse response, ConnectionDetails connection, SamlAddresses ours, string requestId, DateTimeOffset now)
    {
        // A signature is as strong as the digests inside it, which the library doesn't look at.
        foreach (XmlElement digest in response.XmlDocument.GetElementsByTagName("DigestMethod", SignedXml.XmlDsigNamespaceUrl))
        {
            if (!Digests.Contains(digest.GetAttribute("Algorithm")))
                return "WeakDigest";
        }

        var assertion = response.Saml2SecurityToken.Assertion;
        if (!string.Equals(assertion.Issuer?.Value, connection.Issuer, StringComparison.Ordinal))
            return "AnotherIssuer";

        var confirmations = assertion.Subject?.SubjectConfirmations
            .Where(confirmation => confirmation.Method?.OriginalString == Bearer)
            .Select(confirmation => confirmation.SubjectConfirmationData)
            .OfType<Saml2SubjectConfirmationData>().ToList() ?? [];
        if (confirmations.Count == 0)
            return "NotBearer";
        confirmations.RemoveAll(data => !string.Equals(data.Recipient?.OriginalString, ours.AcsUrl, StringComparison.Ordinal));
        if (confirmations.Count == 0)
            return "AnotherRecipient";
        confirmations.RemoveAll(data => !string.Equals(data.InResponseTo?.Value, requestId, StringComparison.Ordinal));
        if (confirmations.Count == 0)
            return "AnotherRequest";
        // Kept in UTC by the library.
        confirmations.RemoveAll(data => data.NotOnOrAfter is not { } end || end <= now.UtcDateTime);
        return confirmations.Count == 0 ? "Expired" : null;
    }

    private static SamlAssertion Said(Saml2Assertion assertion) => new(
        assertion.Subject.NameId?.Value,
        assertion.Subject.NameId?.Format?.OriginalString,
        [
            .. from statement in assertion.Statements.OfType<Saml2AttributeStatement>()
               from attribute in statement.Attributes
               from value in attribute.Values
               select KeyValuePair.Create(attribute.Name, value),
        ],
        [
            .. assertion.Statements.OfType<Saml2AuthenticationStatement>()
                .Select(statement => statement.AuthenticationContext?.ClassReference?.OriginalString).OfType<string>(),
        ]);

    // The provider's reason for giving no answer: the more precise of its two codes. Null for one that isn't SAML's own.
    private static string? FailureStatus(string posted, Saml2Configuration settings)
    {
        try
        {
            var response = new Saml2AuthnResponse(settings);
            new Saml2PostBinding().ReadSamlResponse(FormOf(posted), response);
            return StatusOf(response);
        }
        catch (Exception)
        {
            // Not even that much can be read: the first exception says why.
            return null;
        }
    }

    private static string? StatusOf(Saml2AuthnResponse response)
    {
        if (response.Status is Saml2StatusCodes.Success)
            return null;

        var precise = response.XmlDocument.DocumentElement?["Status", ProtocolNamespace]?["StatusCode", ProtocolNamespace]
            ?["StatusCode", ProtocolNamespace]?.GetAttribute("Value");
        return KnownStatus(precise) ?? response.Status.ToString();
    }

    private static string? KnownStatus(string? code) => code is not null && code.StartsWith(StatusPrefix, StringComparison.Ordinal)
        ? Enum.GetNames<Saml2StatusCodes>().FirstOrDefault(name => name.Equals(code[StatusPrefix.Length..], StringComparison.OrdinalIgnoreCase))
        : null;

    // Goes through the whole document first, with no memory of it: refuses a DTD and what would be slow to read, and counts one kind of
    // element.
    private static int Scan(string xml, string localName, string namespaceUri)
    {
        using var text = new StringReader(xml);
        using var reader = XmlReader.Create(text, new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null });
        var count = 0;
        // For each level, the attributes of the element open there and of those around it.
        Span<int> inScope = stackalloc int[MaxDepth];
        while (reader.Read())
        {
            if (reader.NodeType is not XmlNodeType.Element)
                continue;
            if (reader.Depth >= MaxDepth)
                throw new XmlException("Too many levels.");
            inScope[reader.Depth] = reader.AttributeCount + (reader.Depth == 0 ? 0 : inScope[reader.Depth - 1]);
            if (inScope[reader.Depth] > MaxAttributesInScope)
                throw new XmlException("Too many attributes.");
            if (reader.LocalName == localName && reader.NamespaceURI == namespaceUri)
                count++;
        }

        return count;
    }

    private static Saml2Configuration Settings(ConnectionDetails connection, SamlAddresses ours, List<X509Certificate2> certificates)
    {
        var settings = new Saml2Configuration
        {
            Issuer = ours.EntityId,
            AllowedIssuer = connection.Issuer,
            SingleSignOnDestination = new Uri(connection.SignInUrl!),
            // An administrator gave these certificates: neither their issuer nor their dates make them more or less right.
            CertificateValidationMode = X509CertificateValidationMode.None,
            RevocationMode = X509RevocationMode.NoCheck,
            SignatureValidationAlgorithms = [.. Signatures],
        };
        settings.AllowedAudienceUris.Add(ours.EntityId);
        settings.SignatureValidationCertificates.AddRange(certificates);
        return settings;
    }

    private static SamlForm FormOf(string posted) => new() { Method = HttpMethods.Post, Form = new NameValueCollection { ["SAMLResponse"] = posted } };
}
