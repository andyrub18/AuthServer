using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Security.Cryptography.Xml;
using System.Xml;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;
using AuthServer.Testing;
using Microsoft.AspNetCore.Http;

namespace AuthServer.Tests;

/// <summary>
/// ADR-0034: which answers of a SAML provider are taken. The signature is the library's to check, but these tests are about the answer as a
/// whole: what the library is set to refuse, and what AuthServer compares after it.
/// </summary>
public sealed class SamlProtocolTests
{
    private const string Root = "https://sp.example.test/t/acme/connect/upstream/1";

    private static readonly SamlAddresses Ours = new(Root + "/metadata", Root + "/acs");
    private static readonly SamlAnswer Right = new("user-1", ("email", "ada@contoso.test"));

    // Keys are slow to make, and no test needs one of its own.
    private static readonly X509Certificate2 Key = FakeSamlProvider.NewCertificate();
    private static readonly X509Certificate2 NextKey = FakeSamlProvider.NewCertificate();

    private readonly FakeSamlProvider _provider = new("urn:contoso:idp", Key);
    private readonly SamlAsk _ask;

    public SamlProtocolTests() => _ask = Ask();

    [Theory]
    [InlineData("the assertion signed")]
    [InlineData("the response signed")]
    [InlineData("both signed")]
    [InlineData("SHA-512")]
    [InlineData("a certificate that ended")]
    [InlineData("a comment in the name")]
    public void A_right_answer_is_taken_with_what_it_says(string answer)
    {
        if (answer == "a certificate that ended")
            _provider.Certificate = FakeSamlProvider.NewCertificate(endsInDays: -30);

        var reading = Read(answer switch
        {
            "the response signed" => Right with { Signed = SamlSigned.Response },
            "both signed" => Right with { Signed = SamlSigned.Both },
            "SHA-512" => Right with { SignatureMethod = SignedXml.XmlDsigRSASHA512Url, DigestMethod = SignedXml.XmlDsigSHA512Url },
            // Cut at the comment, the name would be another user's. The library reads it whole.
            "a comment in the name" => Right with { NameId = "user-1<!-- -->.evil" },
            _ => Right,
        });

        Assert.Null(reading.Refusal);
        Assert.Equal(answer == "a comment in the name" ? "user-1.evil" : "user-1", reading.Assertion!.NameId);
        Assert.Equal([KeyValuePair.Create("email", "ada@contoso.test")], reading.Assertion.Attributes);
        Assert.Equal([Right.Context], reading.Assertion.Contexts);
    }

    // The library's refusals are its own exceptions; the plain words are ours, for what it leaves to its caller.
    public static TheoryData<string, SamlAnswer, string> WrongAnswers => new()
    {
        { "unsigned", Right with { Signed = SamlSigned.Nothing }, "InvalidSignatureException" },
        { "signed by another key", Right with { ForgedKey = true }, "InvalidSignatureException" },
        { "changed once signed", Right with { Tamper = xml => xml.Replace("user-1", "user-2", StringComparison.Ordinal) }, "InvalidSignatureException" },
        { "changed once signed, response", Right with { Signed = SamlSigned.Response, Tamper = xml => xml.Replace("user-1", "user-2", StringComparison.Ordinal) }, "InvalidSignatureException" },
        { "SHA-1", Right with { SignatureMethod = SignedXml.XmlDsigRSASHA1Url, DigestMethod = SignedXml.XmlDsigSHA1Url }, "InvalidSignatureException" },
        { "a SHA-1 digest in a SHA-256 signature", Right with { DigestMethod = SignedXml.XmlDsigSHA1Url }, "WeakDigest" },
        { "for another audience", Right with { Audience = "https://another.example.test" }, "SecurityTokenInvalidAudienceException" },
        { "for no audience", Right with { NoAudience = true }, "Saml2SecurityTokenException" },
        { "without conditions", Right with { NoConditions = true }, "Saml2SecurityTokenException" },
        { "expired", Right with { NotOnOrAfter = -20 }, "SecurityTokenInvalidLifetimeException" },
        { "not valid yet", Right with { NotBefore = 20 }, "SecurityTokenNotYetValidException" },
        { "a confirmation that ended", Right with { ConfirmationEnds = -20 }, "Saml2RequestException" },
        { "a confirmation without an end", Right with { ConfirmationEnds = null }, "Saml2RequestException" },
        { "to another address", Right with { Recipient = "https://evil.example.test/acs" }, "AnotherRecipient" },
        // The response around it, unsigned, names the right request.
        { "of another request", Right with { InResponseTo = "_another" }, "AnotherRequest" },
        { "of no request", Right with { InResponseTo = "" }, "AnotherRequest" },
        { "another way to confirm", Right with { Method = "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key" }, "NotBearer" },
        { "of another issuer, inside", Right with { AssertionIssuer = "urn:fabrikam:idp" }, "AnotherIssuer" },
        { "of another issuer, around", Right with { ResponseIssuer = "urn:fabrikam:idp" }, "Saml2RequestException" },
        { "of an issuer that doesn't say so", Right with { ResponseIssuer = "" }, "Saml2RequestException" },
        { "a DTD", Right with { Tamper = xml => "<!DOCTYPE r [<!ENTITY a \"user-1\">]>" + xml }, "XmlException" },
        { "an external entity", Right with { Tamper = xml => "<!DOCTYPE r [<!ENTITY a SYSTEM \"file:///etc/hostname\">]>" + xml.Replace("ada@contoso.test", "&a;", StringComparison.Ordinal) }, "XmlException" },
        { "encrypted", Right with { Tamper = xml => xml.Replace("saml:Assertion", "saml:EncryptedAssertion", StringComparison.Ordinal) }, "EncryptedAssertion" },
        { "too deep", Right with { Tamper = xml => WithMore(xml, Deep(64)) }, "XmlException" },
    };

    [Theory]
    [MemberData(nameof(WrongAnswers), DisableDiscoveryEnumeration = true)]
    public void A_wrong_answer_is_refused(string what, SamlAnswer answer, string reason)
    {
        var reading = Read(answer);

        Assert.True(reading.Assertion is null, what);
        Assert.Equal((reason, null), (reading.Refusal, reading.Status));
    }

    [Fact]
    public void A_confirmation_ends_by_the_server_s_own_clock()
    {
        var posted = _provider.Answer(_ask, Right with { ConfirmationEnds = 5 });

        Assert.Null(SamlProtocol.Read(Connection(), Ours, posted, _ask.RequestId, DateTimeOffset.UtcNow.AddMinutes(4)).Refusal);
        Assert.Equal("Expired", SamlProtocol.Read(Connection(), Ours, posted, _ask.RequestId, DateTimeOffset.UtcNow.AddMinutes(6)).Refusal);
    }

    [Theory]
    [InlineData("before the signed one")]
    [InlineData("around the signed one")]
    [InlineData("with the same id")]
    [InlineData("a response around the signed one")]
    [InlineData("two of them, both signed")]
    public void An_assertion_smuggled_in_beside_a_signed_one_is_refused(string where)
    {
        var evil = Right with { NameId = "attacker" };
        var document = _provider.Response(_ask, Right);
        var signed = FakeSamlProvider.AssertionOf(document);
        if (where == "a response around the signed one")
        {
            _provider.Sign(document, document.DocumentElement!, Right);
            var original = (XmlElement)document.DocumentElement!.CloneNode(deep: true);
            original.RemoveChild(SignatureOf(original));
            document.DocumentElement.SetAttribute("ID", "_evil");
            signed["Subject", FakeSamlProvider.AssertionNamespace]!["NameID", FakeSamlProvider.AssertionNamespace]!.InnerText = "attacker";
            Hide(document, SignatureOf(document.DocumentElement), original);
        }
        else if (where == "two of them, both signed")
        {
            var second = Fragment(document, _provider.Assertion(_ask, evil, "_second"));
            document.DocumentElement!.AppendChild(second);
            foreach (var assertion in document.GetElementsByTagName("Assertion", FakeSamlProvider.AssertionNamespace).Cast<XmlElement>().ToList())
                _provider.Sign(document, assertion, Right);
        }
        else
        {
            _provider.Sign(document, signed, Right);
            var another = Fragment(document, _provider.Assertion(_ask, evil, where == "with the same id" ? "_assertion" : "_evil"));
            document.DocumentElement!.InsertBefore(another, signed);
            if (where != "before the signed one")
            {
                // The signature moves to the evil one, with what it signed inside it or elsewhere in the document.
                var signature = SignatureOf(signed);
                signed.RemoveChild(signature);
                document.DocumentElement.RemoveChild(signed);
                another.InsertAfter(signature, another.FirstChild);
                if (where == "around the signed one")
                {
                    Hide(document, signature, signed);
                }
                else
                {
                    var extensions = document.CreateElement("samlp", "Extensions", FakeSamlProvider.ProtocolNamespace);
                    extensions.AppendChild(signed);
                    document.DocumentElement.InsertAfter(extensions, document.DocumentElement.FirstChild);
                }
            }
        }

        var reading = SamlProtocol.Read(Connection(), Ours, FakeSamlProvider.Encode(document.OuterXml), _ask.RequestId, DateTimeOffset.UtcNow);

        Assert.Null(reading.Assertion);
        Assert.NotNull(reading.Refusal);
    }

    [Theory]
    [InlineData("Responder", null, "Responder")]
    [InlineData("Responder", "AuthnFailed", "AuthnFailed")]
    [InlineData("Requester", "InvalidNameIDPolicy", "InvalidNameIdPolicy")]
    // Not one of SAML's: it may be the provider's own words.
    [InlineData("Responder", "ada@contoso.test", "Responder")]
    [InlineData("ada@contoso.test", null, null)]
    public void A_failure_comes_with_SAML_s_own_word_for_it(string status, string? inner, string? told)
    {
        var reading = Read(new SamlAnswer("user-1") { Status = status, InnerStatus = inner, NoAssertion = true, Signed = SamlSigned.Nothing });

        Assert.Null(reading.Assertion);
        Assert.Equal(told, reading.Status);
        Assert.DoesNotContain("ada", reading.Refusal!, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not base64!")]
    [InlineData("bm90IFhNTA==")]
    [InlineData("PGEvPg==")]
    public void What_is_no_answer_at_all_is_refused(string posted) =>
        Assert.Null(SamlProtocol.Read(Connection(), Ours, posted, _ask.RequestId, DateTimeOffset.UtcNow).Assertion);

    [Fact]
    public void A_message_made_to_be_slow_is_refused_at_once()
    {
        var started = Stopwatch.StartNew();

        // As deep as the length allows: without its own limit, the library takes seconds.
        var deep = Read(Right with { Tamper = xml => WithMore(xml, Deep(25_000)) });
        var tooLong = Read(Right with { Tamper = xml => WithMore(xml, $"<!--{new string('x', 200_000)}-->") });

        Assert.Equal(("XmlException", "TooLong"), (deep.Refusal, tooLong.Refusal));
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(2), $"It took {started.Elapsed}.");
    }

    [Theory]
    [InlineData("on the root")]
    [InlineData("on the way down")]
    [InlineData("on an attribute's value")]
    public void Names_declared_by_the_thousand_are_refused_at_once(string where)
    {
        // Anyone can post it: no signature is needed. The library copies each name in scope one by one, looking through all of them.
        static string Names(int count, int from = 0) => string.Concat(Enumerable.Range(from, count).Select(i => $" xmlns:n{i}=\"u\""));
        static string Down(int levels) => string.Concat(Enumerable.Range(0, levels).Select(i => $"<x{Names(250, i * 250)}>"))
            + string.Concat(Enumerable.Repeat("</x>", levels));
        var spoiled = Right with
        {
            Tamper = xml => where switch
            {
                "on the root" => xml.Replace("<samlp:Response ", $"<samlp:Response{Names(9_000)} ", StringComparison.Ordinal)
                    .Replace("<samlp:Status>", "<samlp:Extensions/><samlp:Status>", StringComparison.Ordinal),
                "on the way down" => xml.Replace("<samlp:Status>", $"<samlp:Extensions>{Down(36)}</samlp:Extensions><samlp:Status>", StringComparison.Ordinal),
                _ => WithMore(xml, $"<saml:Attribute Name=\"names\"><saml:AttributeValue{Names(9_000)}/></saml:Attribute>"),
            },
        };
        var posted = _provider.Answer(_ask, spoiled);
        Assert.InRange(posted.Length, 190_000, SamlProtocol.MaxLength);
        var started = Stopwatch.StartNew();

        var reading = SamlProtocol.Read(Connection(), Ours, posted, _ask.RequestId, DateTimeOffset.UtcNow);

        Assert.Equal("XmlException", reading.Refusal);
        Assert.True(started.Elapsed < TimeSpan.FromSeconds(1), $"It took {started.Elapsed}.");
    }

    [Theory]
    [InlineData("the address")]
    [InlineData("the context")]
    [InlineData("the audience")]
    [InlineData("the issuer")]
    public void A_comment_never_cuts_what_was_signed(string where)
    {
        // A comment isn't part of what is signed, so anyone who holds an answer can add one. What comes after it must still count.
        var (answer, whole) = where switch
        {
            "the address" => (Right with { Attributes = [("email", "boss@contoso.test.evil.test")] }, "contoso.test.evil"),
            "the context" => (Right with { Context = "https://refeds.org/profile/mfa.not" }, "profile/mfa.not"),
            "the audience" => (Right with { Audience = Ours.EntityId + ".evil.test" }, "/metadata.evil"),
            _ => (Right with { AssertionIssuer = _provider.Issuer + ".evil" }, "contoso:idp.evil"),
        };
        var cut = whole.LastIndexOf('.');

        var reading = Read(answer with { Tamper = xml => xml.Replace(whole, $"{whole[..cut]}<!-- -->{whole[cut..]}", StringComparison.Ordinal) });

        if (where is "the audience" or "the issuer")
            Assert.Null(reading.Assertion);
        else
            Assert.Contains(whole, reading.Assertion!.Attributes[0].Value + reading.Assertion.Contexts[0], StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("user-1", "user-2")]
    [InlineData(" Destination=", " Consent=\"urn:x\" Destination=")]
    public void With_both_parts_signed_neither_can_be_changed(string before, string after) => Assert.Equal(
        "InvalidSignatureException",
        Read(Right with { Signed = SamlSigned.Both, Tamper = xml => xml.Replace(before, after, StringComparison.Ordinal) }).Refusal);

    [Theory]
    [InlineData("Responder")]
    [InlineData("AuthnFailed")]
    public void A_failure_around_a_signed_assertion_is_still_a_failure(string status)
    {
        var reading = Read(Right with { Status = status });

        Assert.Equal((null, "NoSuccess", status), (reading.Assertion, reading.Refusal, reading.Status));
    }

    [Fact]
    public void Our_addresses_are_the_server_s_own_whatever_host_a_request_names()
    {
        // Else another application of the same provider could have its users' answers taken here.
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("another.example.test");
        var id = Guid.NewGuid();

        var ours = SamlAddresses.Of(context, "acme", new Uri("https://sp.example.test"), id);

        Assert.Equal(new SamlAddresses(
            $"https://sp.example.test/t/acme/connect/upstream/{id}/metadata", $"https://sp.example.test/t/acme/connect/upstream/{id}/acs"), ours);
    }

    [Fact]
    public void Any_of_the_connection_s_certificates_will_do_while_the_provider_changes_its_own()
    {
        var connection = Connection(NextKey, Key);

        var before = SamlProtocol.Read(connection, Ours, _provider.Answer(_ask, Right), _ask.RequestId, DateTimeOffset.UtcNow);
        _provider.Certificate = NextKey;
        var after = SamlProtocol.Read(connection, Ours, _provider.Answer(_ask, Right), _ask.RequestId, DateTimeOffset.UtcNow);
        var removed = SamlProtocol.Read(Connection(Key), Ours, _provider.Answer(_ask, Right), _ask.RequestId, DateTimeOffset.UtcNow);

        Assert.Equal((null, null, "InvalidSignatureException"), (before.Refusal, after.Refusal, removed.Refusal));
    }

    [Fact]
    public void The_request_names_nobody_and_asks_for_no_kind_of_name()
    {
        var address = new Uri(SamlProtocol.SignInAddress(Connection(), Ours, "_0123", fresh: false));

        Assert.StartsWith(_provider.SignInUrl + "&SAMLRequest=", address.AbsoluteUri);
        var ask = FakeSamlProvider.Read(address);
        Assert.Equal(new SamlAsk("_0123", "_0123", Ours.EntityId, Ours.AcsUrl, Fresh: false, ask.Xml), ask);
        Assert.Contains("ProtocolBinding=\"urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST\"", ask.Xml);
        Assert.All(["Subject", "NameIDPolicy", "ForceAuthn", "Signature", "RequestedAuthnContext"], word => Assert.DoesNotContain(word, ask.Xml));
        Assert.True(FakeSamlProvider.Read(new Uri(SamlProtocol.SignInAddress(Connection(), Ours, "_0123", fresh: true))).Fresh);
    }

    [Fact]
    public void Our_metadata_holds_our_two_addresses()
    {
        var document = new XmlDocument();
        document.LoadXml(SamlProtocol.Metadata(Ours));

        Assert.Equal(("EntityDescriptor", Ours.EntityId), (document.DocumentElement!.LocalName, document.DocumentElement.GetAttribute("entityID")));
        var role = Assert.Single(document.DocumentElement.ChildNodes.Cast<XmlElement>());
        Assert.Equal(("SPSSODescriptor", "true", "false"),
            (role.LocalName, role.GetAttribute("WantAssertionsSigned"), role.GetAttribute("AuthnRequestsSigned")));
        var acs = Assert.Single(role.ChildNodes.Cast<XmlElement>());
        Assert.Equal(("AssertionConsumerService", "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST", Ours.AcsUrl),
            (acs.LocalName, acs.GetAttribute("Binding"), acs.GetAttribute("Location")));
    }

    [Fact]
    public void A_provider_s_metadata_gives_its_issuer_its_sign_in_address_and_its_certificates()
    {
        var metadata = SamlProtocol.ReadMetadata(_provider.Metadata(certificates: [Key, NextKey]), out var error);

        Assert.Null(error);
        Assert.Equal((_provider.Issuer, _provider.SignInUrl), (metadata!.Issuer, metadata.SignInUrl));
        Assert.Equal([Convert.ToBase64String(Key.RawData), Convert.ToBase64String(NextKey.RawData)], metadata.Certificates);
    }

    [Theory]
    [InlineData("nothing")]
    [InlineData("not XML")]
    [InlineData("another document")]
    [InlineData("a service's own")]
    [InlineData("no redirect")]
    [InlineData("no certificate")]
    [InlineData("two providers")]
    [InlineData("a DTD")]
    [InlineData("too deep")]
    [InlineData("too long")]
    public void Metadata_that_cannot_be_used_is_refused_without_quoting_it(string what)
    {
        var right = _provider.Metadata();
        var spoiled = what switch
        {
            "nothing" => "",
            "not XML" => "someone@contoso.test",
            "another document" => "<html><body>someone@contoso.test</body></html>",
            "a service's own" => SamlProtocol.Metadata(Ours),
            "no redirect" => _provider.Metadata(binding: "SOAP"),
            "no certificate" => right.Replace("X509Data", "Nothing", StringComparison.Ordinal),
            "two providers" => $"""<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">{Body(right)}{Body(right)}</md:EntitiesDescriptor>""",
            "a DTD" => "<!DOCTYPE r [<!ENTITY a \"b\">]>" + Body(right),
            "too deep" => Body(right).Replace("</md:IDPSSODescriptor>", Deep(64).Replace("saml:", "", StringComparison.Ordinal) + "</md:IDPSSODescriptor>", StringComparison.Ordinal),
            "too long" => right + $"<!--{new string('x', SamlProtocol.MaxLength)}-->",
            _ => throw new ArgumentOutOfRangeException(nameof(what)),
        };

        Assert.Null(SamlProtocol.ReadMetadata(spoiled, out var error));
        Assert.NotNull(error);
        Assert.DoesNotContain("someone", error, StringComparison.Ordinal);
    }

    private SamlReading Read(SamlAnswer answer) =>
        SamlProtocol.Read(Connection(), Ours, _provider.Answer(_ask, answer), _ask.RequestId, DateTimeOffset.UtcNow);

    // What the provider reads from the request that a browser brings it.
    private SamlAsk Ask() => FakeSamlProvider.Read(new Uri(SamlProtocol.SignInAddress(Connection(), Ours, "_00112233445566778899aabbccddeeff", fresh: false)));

    private ConnectionDetails Connection(params X509Certificate2[] certificates) => new(
        Guid.NewGuid(), ConnectionKind.Saml, "Contoso", _provider.Issuer, ClientId: null, ["contoso.test"], CreateUsers: false, Required: false,
        TrustsSecondFactor: false, Enabled: true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, _provider.SignInUrl,
        [.. (certificates.Length == 0 ? [_provider.Certificate] : certificates).Select(certificate => Convert.ToBase64String(certificate.RawData))]);

    private static string Deep(int levels) =>
        $"<saml:Attribute Name=\"deep\"><saml:AttributeValue>{string.Concat(Enumerable.Repeat("<x>", levels))}{string.Concat(Enumerable.Repeat("</x>", levels))}</saml:AttributeValue></saml:Attribute>";

    private static string WithMore(string xml, string attributes) =>
        xml.Replace("</saml:AttributeStatement>", attributes + "</saml:AttributeStatement>", StringComparison.Ordinal);

    private static string Body(string xml) => xml[(xml.IndexOf("?>", StringComparison.Ordinal) + 2)..];

    private static XmlElement SignatureOf(XmlElement element) => element["Signature", SignedXml.XmlDsigNamespaceUrl]!;

    private static XmlElement Fragment(XmlDocument document, string xml)
    {
        var fragment = document.CreateDocumentFragment();
        fragment.InnerXml = xml;
        return (XmlElement)fragment.FirstChild!;
    }

    // Puts what was signed inside the signature itself, where a schema allows anything.
    private static void Hide(XmlDocument document, XmlElement signature, XmlElement signed)
    {
        var anything = document.CreateElement("ds", "Object", SignedXml.XmlDsigNamespaceUrl);
        anything.AppendChild(signed);
        signature.AppendChild(anything);
    }
}
