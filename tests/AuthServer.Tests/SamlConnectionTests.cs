using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Testing;

namespace AuthServer.Tests;

/// <summary>ADR-0034: what a tenant's connection to a SAML provider may be, and the certificates it takes.</summary>
public sealed class SamlConnectionTests
{
    private static readonly X509Certificate2 Key = FakeSamlProvider.NewCertificate();
    private static readonly X509Certificate2 NextKey = FakeSamlProvider.NewCertificate(endsInDays: 730);

    private static readonly ConnectionInput Saml = new(
        ConnectionKind.Saml, "Contoso", ClientId: null, ClientSecret: null, ["contoso.test"], Issuer: "http://adfs.contoso.test/adfs/services/trust",
        SignInUrl: "https://adfs.contoso.test/adfs/ls/?idp=1", Certificates: [Key.ExportCertificatePem()]);

    private readonly FakeAudit _audit = new();
    private readonly FakeConnections _store = new();

    private ConnectionService Service => new(_store, _audit.Service, TimeProvider.System);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("http://adfs.contoso.test/adfs/services/trust")]
    [InlineData("urn:contoso:idp")]
    [InlineData("https://accounts.google.com/o/saml2?idpid=C0123")]
    [InlineData("contoso")]
    public async Task An_issuer_is_the_provider_s_own_name_and_need_not_be_an_address(string issuer)
    {
        var connection = (await Service.CreateAsync(Saml with { Issuer = $" {issuer} ", SubjectAttribute = " id " }, Cancellation)).Value!;

        Assert.Equal((issuer, "https://adfs.contoso.test/adfs/ls/?idp=1", "id", null),
            (connection.Issuer, connection.SignInUrl, connection.SubjectAttribute, connection.ClientId));
        Assert.Equal([Convert.ToBase64String(Key.RawData)], connection.Certificates);
        Assert.Null(_store.Secret);
        Assert.Equal("saml", AuditService.DataOf(Assert.Single(_audit.Events))["kind"]);
    }

    public static TheoryData<string, ConnectionInput> Mistakes => new()
    {
        { "no issuer", Saml with { Issuer = null } },
        { "a long issuer", Saml with { Issuer = new string('a', 301) } },
        { "no address", Saml with { SignInUrl = null } },
        { "http", Saml with { SignInUrl = "http://adfs.contoso.test/adfs/ls" } },
        { "a script", Saml with { SignInUrl = "javascript:alert(1)" } },
        { "a relative address", Saml with { SignInUrl = "/adfs/ls" } },
        { "a user name", Saml with { SignInUrl = "https://ada:secret@adfs.contoso.test/adfs/ls" } },
        { "a fragment", Saml with { SignInUrl = "https://adfs.contoso.test/adfs/ls#here" } },
        { "a long address", Saml with { SignInUrl = "https://adfs.contoso.test/" + new string('a', 1000) } },
        { "no certificate", Saml with { Certificates = null } },
        { "an empty list", Saml with { Certificates = [] } },
        { "a blank certificate", Saml with { Certificates = [" "] } },
        { "not a certificate", Saml with { Certificates = ["secret"] } },
        { "a blank subject attribute", Saml with { SubjectAttribute = " " } },
        { "a client id", Saml with { ClientId = "app" } },
        { "a client secret", Saml with { ClientSecret = "secret" } },
        { "a directory", Saml with { DirectoryId = Guid.NewGuid().ToString() } },
        { "an Entra connection's", new(ConnectionKind.Entra, "Contoso", "app", "secret", ["contoso.test"], Guid.NewGuid().ToString(), Certificates: [Key.ExportCertificatePem()]) },
        { "a Google connection's", new(ConnectionKind.Google, "Contoso", "app", "secret", ["contoso.test"], SignInUrl: "https://adfs.contoso.test/adfs/ls") },
        { "a generic connection's", new(ConnectionKind.Oidc, "Contoso", "app", "secret", ["contoso.test"], Issuer: "https://idp.contoso.test", SubjectAttribute: "id") },
    };

    [Theory]
    [MemberData(nameof(Mistakes), DisableDiscoveryEnumeration = true)]
    public async Task Each_kind_needs_its_own_settings_and_refuses_the_others(string what, ConnectionInput input)
    {
        var result = await Service.CreateAsync(input, Cancellation);

        Assert.True(result.Code == ConnectionService.Invalid.Code, what);
        Assert.DoesNotContain(result.Errors, error => error.Contains("secret", StringComparison.Ordinal) && !error.StartsWith("A SAML", StringComparison.Ordinal));
        Assert.Empty(_store.All);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task A_kind_without_a_secret_does_not_lift_the_need_for_one_elsewhere()
    {
        var result = await Service.CreateAsync(
            new ConnectionInput(ConnectionKind.Google, "Google", ClientId: null, ClientSecret: null, ["contoso.test"]), Cancellation);

        Assert.Equal([ConnectionService.Invalid.Message, "The client id is required.", "The client secret is required."], result.Errors);
    }

    [Fact]
    public async Task A_certificate_is_added_beside_the_old_one_which_then_goes()
    {
        var id = (await Service.CreateAsync(Saml, Cancellation)).Value!.Id;

        var both = await Service.UpdateAsync(id, new ConnectionChanges(Certificates: [Key.ExportCertificatePem() + "\n" + NextKey.ExportCertificatePem()]), Cancellation);
        // As it is already, in another order: nothing to record.
        await Service.UpdateAsync(id, new ConnectionChanges(Certificates: [Convert.ToBase64String(NextKey.RawData), Convert.ToBase64String(Key.RawData)]), Cancellation);
        var one = await Service.UpdateAsync(id, new ConnectionChanges(Certificates: [NextKey.ExportCertificatePem()], SignInUrl: "https://new.contoso.test/sso"), Cancellation);

        Assert.Equal(2, both.Value!.Certificates.Count);
        Assert.Equal([Convert.ToBase64String(NextKey.RawData)], one.Value!.Certificates);
        Assert.Equal([null, "certificates", "sign_in_url certificates"], _audit.Events.Select(e => AuditService.DataOf(e).GetValueOrDefault("fields")));
    }

    [Fact]
    public async Task A_change_that_is_not_for_the_connection_s_kind_or_provider_changes_nothing()
    {
        var saml = (await Service.CreateAsync(Saml, Cancellation)).Value!.Id;
        var google = (await Service.CreateAsync(new ConnectionInput(ConnectionKind.Google, "Google", "app", "secret", ["fabrikam.test"]), Cancellation)).Value!.Id;

        foreach (var (id, changes) in new[]
        {
            (saml, new ConnectionChanges(Name: "New", ClientId: "app")),
            (saml, new ConnectionChanges(Name: "New", ClientSecret: "secret")),
            (saml, new ConnectionChanges(Name: "New", ExpectedIssuer: "urn:another:idp")),
            (saml, new ConnectionChanges(Name: "New", Certificates: [])),
            (saml, new ConnectionChanges(Name: "New", SignInUrl: "http://adfs.contoso.test")),
            (google, new ConnectionChanges(Name: "New", SignInUrl: "https://idp.contoso.test")),
            (google, new ConnectionChanges(Name: "New", Certificates: [Key.ExportCertificatePem()])),
        })
            Assert.Equal(ConnectionService.Invalid.Code, (await Service.UpdateAsync(id, changes, Cancellation)).Code);

        Assert.Equal(["Contoso", "Google"], _store.All.Select(connection => connection.Name));
        Assert.Equal(2, _audit.Events.Count);
        Assert.True((await Service.UpdateAsync(saml, new ConnectionChanges(Name: "New", ExpectedIssuer: Saml.Issuer), Cancellation)).Succeeded);
    }

    [Fact]
    public async Task A_connection_has_at_most_five_certificates_each_once()
    {
        var many = Enumerable.Range(0, 6).Select(_ => SmallCertificate()).ToList();

        Assert.True((await Service.CreateAsync(Saml with { Certificates = [.. many[..5], many[0]] }, Cancellation)).Succeeded);
        Assert.Contains("A connection has at most 5 certificates.", (await Service.CreateAsync(Saml with { Certificates = many }, Cancellation)).Errors);
    }

    [Fact]
    public void A_certificate_is_read_from_PEM_or_base64_and_a_private_key_beside_it_is_left_out()
    {
        using var key = Key.GetRSAPrivateKey();
        var pem = Key.ExportCertificatePem();
        var expected = new ProviderCertificate(
            Convert.ToBase64String(Key.RawData), Convert.ToHexString(SHA256.HashData(Key.RawData)), new DateTimeOffset(Key.NotAfter.ToUniversalTime()));

        foreach (var text in new[] { pem, $"  {pem}\n", Convert.ToBase64String(Key.RawData), Convert.ToBase64String(Key.RawData, Base64FormattingOptions.InsertLineBreaks), $"{key!.ExportPkcs8PrivateKeyPem()}\n{pem}" })
        {
            Assert.Equal([expected], ProviderCertificate.Read(text, out var error));
            Assert.Null(error);
        }

        Assert.Equal(expected, ProviderCertificate.From(expected.Data));
        Assert.Equal(pem, expected.ToPem());
        Assert.Empty(ProviderCertificate.Read(key.ExportPkcs8PrivateKeyPem(), out var alone));
        Assert.NotNull(alone);
    }

    [Fact]
    public void A_certificate_needs_an_RSA_key_that_is_long_enough()
    {
        using var small = FakeSamlProvider.NewCertificate(bits: 1024);
        using var curve = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var elliptic = new CertificateRequest("CN=curve", curve, HashAlgorithmName.SHA256).CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));

        foreach (var certificate in new[] { small, elliptic })
        {
            Assert.Empty(ProviderCertificate.Read(certificate.ExportCertificatePem(), out var error));
            Assert.Equal("A certificate needs an RSA key of 2048 bits or more.", error);
            // Nor beside one that will do.
            Assert.Empty(ProviderCertificate.Read(Key.ExportCertificatePem() + "\n" + certificate.ExportCertificatePem(), out _));
        }
    }

    // One key for them all: another certificate is another one, whatever its key.
    private static string SmallCertificate()
    {
        using var key = Key.GetRSAPrivateKey();
        using var certificate = new CertificateRequest($"CN={Guid.NewGuid()}", key!, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow, DateTimeOffset.UtcNow.AddDays(1));
        return certificate.ExportCertificatePem();
    }
}
