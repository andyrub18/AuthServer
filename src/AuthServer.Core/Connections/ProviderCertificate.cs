using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace AuthServer.Core.Connections;

/// <summary>
/// A certificate that a SAML provider signs its answers with (ADR-0034). It's public. Trust in it comes from the administrator who gave
/// it: its dates and its issuer aren't checked.
/// </summary>
/// <param name="Data">The certificate itself, in base64: how it's stored.</param>
/// <param name="Thumbprint">SHA-256, in hexadecimal.</param>
public sealed record ProviderCertificate(string Data, string Thumbprint, DateTimeOffset EndsAt)
{
    /// <summary>In bytes. One with an RSA key of 4096 bits takes about 2,000.</summary>
    public const int MaxLength = 8 * 1024;

    private const int MinKeyBits = 2048;

    private const string PemLabel = "CERTIFICATE";

    /// <summary>As a certificate's file has it, for a form.</summary>
    public string ToPem() => PemEncoding.WriteString(PemLabel, Convert.FromBase64String(Data));

    /// <summary>A stored certificate.</summary>
    public static ProviderCertificate From(string data)
    {
        using var certificate = X509CertificateLoader.LoadCertificate(Convert.FromBase64String(data));
        return From(certificate);
    }

    /// <summary>
    /// Reads what was typed or pasted: one certificate in base64, or any number of them as PEM. Anything else in the PEM is left out, a
    /// private key first of all.
    /// </summary>
    /// <param name="error">Why nothing was read, without what was typed.</param>
    public static IReadOnlyList<ProviderCertificate> Read(string? text, out string? error)
    {
        error = null;
        var certificates = new X509Certificate2Collection();
        try
        {
            if (text?.Contains("-----BEGIN", StringComparison.Ordinal) is true)
                certificates.ImportFromPem(text);
            else if (!string.IsNullOrWhiteSpace(text))
                certificates.Add(X509CertificateLoader.LoadCertificate(Convert.FromBase64String(text)));

            if (certificates.Count == 0)
                error = "A certificate is a PEM block or its base64 text: this isn't one.";
            else if (certificates.Any(certificate => certificate.RawData.Length > MaxLength))
                error = "A certificate is too long.";
            else if (certificates.Any(certificate => !HasStrongKey(certificate)))
                error = "A certificate needs an RSA key of 2048 bits or more.";
            return error is null ? [.. certificates.Select(From)] : [];
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException or ArgumentException)
        {
            error = "A certificate is a PEM block or its base64 text: this isn't one.";
            return [];
        }
        finally
        {
            foreach (var certificate in certificates)
                certificate.Dispose();
        }
    }

    private static ProviderCertificate From(X509Certificate2 certificate) => new(
        Convert.ToBase64String(certificate.RawData),
        certificate.GetCertHashString(HashAlgorithmName.SHA256),
        new DateTimeOffset(certificate.NotAfter.ToUniversalTime()));

    private static bool HasStrongKey(X509Certificate2 certificate)
    {
        using var key = certificate.GetRSAPublicKey();
        return key is { KeySize: >= MinKeyBits };
    }
}
