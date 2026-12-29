using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;

namespace AuthServer.Tests;

/// <summary>ADR-0034: who a SAML provider's answer names, which address counts, and what a second factor there is worth.</summary>
public sealed class SamlClaimsTests
{
    private const string Email = "ada@contoso.test";
    private const string Schema = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/";
    private const string Transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";
    private const string EmailFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

    [Fact]
    public void The_name_id_says_who_it_is_unless_an_attribute_was_chosen()
    {
        Assert.Equal("name", Read([("id", "attribute")])!.Identity.Subject);
        Assert.Equal("attribute", Read([("id", "attribute")], subjectAttribute: "id")!.Identity.Subject);
        // Never the NameID instead: it could be another person's attribute.
        Assert.Null(Read([("ID", "attribute")], subjectAttribute: "id"));
        Assert.Null(Read([("id", "one"), ("id", "two")], subjectAttribute: "id"));
    }

    [Fact]
    public void A_name_that_is_new_at_each_sign_in_is_no_one_s_id()
    {
        Assert.Null(Read([("email", Email)], format: Transient));
        Assert.Equal("attribute", Read([("id", "attribute")], format: Transient, subjectAttribute: "id")!.Identity.Subject);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("a\nb")]
    public void An_id_that_could_not_be_kept_is_refused(string? nameId) => Assert.Null(Read([("email", Email)], nameId));

    [Fact]
    public void An_id_too_long_to_keep_is_refused_never_cut()
    {
        Assert.NotNull(Read([], new string('a', 255)));
        Assert.Null(Read([], new string('a', 256)));
    }

    [Theory]
    [InlineData(Schema + "emailaddress")]
    [InlineData("email")]
    [InlineData("mail")]
    [InlineData("urn:oid:0.9.2342.19200300.100.1.3")]
    public void An_address_is_read_from_the_names_that_providers_give_it(string name) =>
        Assert.Equal(Email, Read([(name, Email)])!.Identity.TrustedEmail);

    [Fact]
    public void The_first_name_present_decides_even_when_it_says_nothing_clear()
    {
        Assert.Equal(Email, Read([("mail", "eve@contoso.test"), ("email", Email)])!.Identity.TrustedEmail);
        Assert.Null(Read([("email", Email), ("email", "eve@contoso.test"), ("mail", Email)])!.Identity.TrustedEmail);
        Assert.Null(Read([("email", "eve@elsewhere.test"), ("mail", Email)])!.Identity.TrustedEmail);
        // Names are exact: a provider's own attribute, whatever it means there, isn't one of these.
        Assert.Null(Read([("Email", Email), ("upn", Email), ("name", Email)])!.Identity.TrustedEmail);
    }

    [Fact]
    public void A_name_id_is_an_address_only_when_its_format_says_so_and_no_attribute_does()
    {
        Assert.Equal(Email, Read([], Email, EmailFormat)!.Identity.TrustedEmail);
        Assert.Null(Read([], Email)!.Identity.TrustedEmail);
        Assert.Equal(Email, Read([("mail", Email)], "eve@contoso.test", EmailFormat)!.Identity.TrustedEmail);
        Assert.Null(Read([("mail", "eve@elsewhere.test")], Email, EmailFormat)!.Identity.TrustedEmail);
    }

    [Theory]
    [InlineData("ada@fabrikam.test")]
    [InlineData("ada@sub.contoso.test")]
    [InlineData("ada@evil.test@contoso.test")]
    [InlineData("аda@contoso.test")] // A Cyrillic "а".
    [InlineData("ada@contoso.test\n")]
    [InlineData("")]
    public void An_address_that_the_connection_s_provider_does_not_answer_for_does_not_count(string email) =>
        Assert.Null(Read([("email", email)])!.Identity.TrustedEmail);

    [Theory]
    [InlineData(Schema + "givenname", Schema + "surname")]
    [InlineData("givenName", "surname")]
    [InlineData("firstName", "lastName")]
    [InlineData("firstName", "sn")]
    [InlineData("urn:oid:2.5.4.42", "urn:oid:2.5.4.4")]
    public void Names_are_read_from_the_names_that_providers_give_them(string first, string last)
    {
        var identity = Read([(first, "Ada"), (last, "Lovelace")])!.Identity;

        Assert.Equal(("Ada", "Lovelace"), (identity.FirstName, identity.LastName));
    }

    [Fact]
    public void A_second_factor_is_what_the_provider_says_in_one_of_two_ways()
    {
        const string methods = "http://schemas.microsoft.com/claims/authnmethodsreferences";
        const string password = "http://schemas.microsoft.com/ws/2008/06/identity/authenticationmethod/password";

        Assert.True(Read([(methods, password), (methods, "http://schemas.microsoft.com/claims/multipleauthn")])!.SecondFactor);
        Assert.True(Read([], context: "https://refeds.org/profile/mfa")!.SecondFactor);
        Assert.False(Read([(methods, password)])!.SecondFactor);
        Assert.False(Read([("another", "http://schemas.microsoft.com/claims/multipleauthn")])!.SecondFactor);
        Assert.False(Read([], context: "https://refeds.org/profile/sfa")!.SecondFactor);
    }

    [Fact]
    public void Nothing_of_what_was_said_shows_in_a_record_s_text() =>
        Assert.Equal(nameof(SamlAssertion), new SamlAssertion(Email, null, [KeyValuePair.Create("email", Email)], []).ToString());

    private static UpstreamAnswer? Read(
        (string Name, string Value)[] attributes, string? nameId = "name", string? format = null, string? subjectAttribute = null, string? context = null) =>
        SamlClaims.Read(
            new ConnectionDetails(
                Guid.NewGuid(), ConnectionKind.Saml, "Contoso", "urn:contoso:idp", ClientId: null, ["contoso.test"], CreateUsers: true, Required: false,
                TrustsSecondFactor: true, Enabled: true, DateTimeOffset.UtcNow, DateTimeOffset.UtcNow, "https://idp.contoso.test/sso", [], subjectAttribute),
            new SamlAssertion(
                nameId, format, [.. attributes.Select(attribute => KeyValuePair.Create(attribute.Name, attribute.Value))], context is null ? [] : [context]));
}
