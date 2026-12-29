using System.Globalization;
using System.Text;
using AuthServer.Core.Theming;

namespace AuthServer.Core.Tenancy;

/// <summary>The rules for a tenant's look (ADR-0016): its accent color, its logo and its email sender name.</summary>
public static class Branding
{
    public const int MaxSenderNameLength = 64;

    /// <summary>The largest logo, in bytes: 200 KB.</summary>
    public const int MaxLogoBytes = 200 * 1024;

    public const string Png = "image/png";
    public const string Jpeg = "image/jpeg";
    public const string WebP = "image/webp";

    /// <summary>The logo's accepted types. Never SVG: it can carry scripts.</summary>
    public static IReadOnlyList<string> LogoTypes { get; } = [Png, Jpeg, WebP];

    /// <summary>Whether <paramref name="value"/> is <c>#RRGGBB</c>: nothing else may reach a style sheet.</summary>
    public static bool IsAccentColor(string? value) => ColorContrast.IsColor(value);

    /// <summary>
    /// The logo type that <paramref name="content"/>'s first bytes show (its signature), or null. The image isn't decoded.
    /// </summary>
    public static string? LogoTypeOf(ReadOnlySpan<byte> content)
    {
        if (content.StartsWith((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]))
            return Png;
        if (content.StartsWith((ReadOnlySpan<byte>)[0xFF, 0xD8, 0xFF]))
            return Jpeg;
        if (content.Length >= 12 && content[..4].SequenceEqual("RIFF"u8) && content[8..12].SequenceEqual("WEBP"u8))
            return WebP;
        return null;
    }

    /// <summary>
    /// A sender name's problems: at most <see cref="MaxSenderNameLength"/> characters, none a control character or an invisible
    /// formatting one (direction overrides and zero-width characters, which make a name read as another).
    /// </summary>
    public static List<string> ValidateSenderName(string senderName)
    {
        ArgumentNullException.ThrowIfNull(senderName);
        var errors = new List<string>();
        if (senderName.Length > MaxSenderNameLength)
            errors.Add($"An email sender name has at most {MaxSenderNameLength} characters.");
        if (senderName.Any(char.IsControl))
            errors.Add("An email sender name can't hold control characters, such as line breaks.");
        // By whole character: the tag characters past U+FFFF are formatting too.
        if (senderName.EnumerateRunes().Any(character => Rune.GetUnicodeCategory(character) == UnicodeCategory.Format))
            errors.Add("An email sender name can't hold invisible formatting characters, such as direction marks.");
        return errors;
    }
}
