using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The credentials of a production server (ADR-0001): a certificate encrypts the codes and refresh tokens that only the server reads.
/// The other tests use <c>Ephemeral</c> credentials, whose key is of another kind.
/// </summary>
public sealed class EncryptionCertificateTests(AuthServerFactory factory) : IDisposable
{
    private const string CertificatePassword = "for this test alone";

    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("authserver-tests-");

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_refresh_token_outlives_a_restart_and_works_only_with_the_server_s_certificate()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var certificate = CreateCertificate();
        var pkce = Pkce.Create();
        TokenSet tokens;
        await using (var server = WithCertificate(certificate))
        {
            using var browser = AuthServerFactory.CreateBrowser(server);
            var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
            tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        }

        // This server shares the database and the tenant's signing keys, but not the certificate.
        using var elsewhere = factory.CreateBrowser();
        var refused = await Oidc.PostTokenRequestAsync(elsewhere.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        await using var restarted = WithCertificate(certificate);
        using var later = AuthServerFactory.CreateBrowser(restarted);
        var refreshed = await Oidc.RefreshAsync(later.Http, client, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        Assert.Contains("\"invalid_grant\"", await refused.Content.ReadAsStringAsync(Cancellation));
        var identityToken = await Oidc.ValidateAsync(later.Http, factory.Tenant, refreshed.IdentityToken!, client.ClientId);
        Assert.Equal(user.Id.ToString(), identityToken.Subject);
    }

    public void Dispose() => _directory.Delete(recursive: true);

    private WebApplicationFactory<Program> WithCertificate(string path) => factory.WithWebHostBuilder(builder =>
    {
        builder.UseSetting("AuthServer:Credentials:Mode", "Certificates");
        // This mode asks for both: one certificate serves here.
        foreach (var section in new[] { "AuthServer:Credentials:Encryption", "DataProtection:Certificate" })
        {
            builder.UseSetting($"{section}:Path", path);
            builder.UseSetting($"{section}:Password", CertificatePassword);
        }
    });

    private string CreateCertificate()
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=AuthServer tests", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyEncipherment, critical: true));
        using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));
        var path = Path.Combine(_directory.FullName, "encryption.pfx");
        File.WriteAllBytes(path, certificate.Export(X509ContentType.Pkcs12, CertificatePassword));
        return path;
    }
}
