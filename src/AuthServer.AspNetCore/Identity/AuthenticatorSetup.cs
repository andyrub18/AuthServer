using System.Security.Cryptography;
using System.Text;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.DataProtection;
using Net.Codecrete.QrCodeGenerator;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// A new authenticator key between the setup page and its form's answer (ADR-0021): in a hidden field, protected with Data
/// Protection for one user of one tenant, for 10 minutes. Nothing is stored until a code from it is confirmed.
/// </summary>
internal sealed class AuthenticatorSetupKeys(IDataProtectionProvider dataProtection)
{
    /// <summary>How long a key shown on a setup page can be confirmed.</summary>
    public static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(10);

    private const string Purpose = "AuthServer.Authenticator.Setup";

    public string Protect(User user, string key) => ProtectorFor(user).Protect(key, Lifetime);

    /// <summary>The key, or null when the field was changed, expired, or protected for someone else.</summary>
    public string? Unprotect(User user, string? protectedKey)
    {
        if (string.IsNullOrEmpty(protectedKey))
            return null;

        try
        {
            return ProtectorFor(user).Unprotect(protectedKey);
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private ITimeLimitedDataProtector ProtectorFor(User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return dataProtection.CreateProtector(Purpose, user.TenantId.ToString(), user.Id.ToString()).ToTimeLimitedDataProtector();
    }
}

/// <summary>
/// A new key as a setup page shows it: a QR code an authenticator app scans, drawn here as an SVG image the page holds, so no
/// request carries the key or its URI; and the key as text, in groups of four, for an app that can't scan (ADR-0021).
/// </summary>
internal sealed record AuthenticatorKeyView(string QrCodeDataUri, string GroupedKey)
{
    /// <param name="issuer">The tenant's display name.</param>
    /// <param name="account">The user's address.</param>
    public static AuthenticatorKeyView For(string issuer, string account, string key)
    {
        var uri = AuthenticatorService.UriFor(issuer, account, key);
        var svg = QrCode.EncodeText(uri, QrCode.Ecc.Medium).ToSvgString(4, "#000000", "#ffffff");
        var image = "data:image/svg+xml;base64," + Convert.ToBase64String(Encoding.UTF8.GetBytes(svg));
        return new AuthenticatorKeyView(image, string.Join(' ', key.Chunk(4).Select(group => new string(group))));
    }

    /// <summary>Nothing of the key: the record's own would print it, and the QR code that holds it with the user's address.</summary>
    public override string ToString() => nameof(AuthenticatorKeyView);
}
