using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace AuthServer.Core.Tenancy;

/// <summary>The rules for a tenant's look (ADR-0016): its accent color, its logo and its email sender name.</summary>
public static partial class Branding
{
    /// <summary>The accent color of tenants that set none, as AuthServer's style sheet has it.</summary>
    public const string DefaultAccentColor = "#2457c5";

    public const int MaxSenderNameLength = 64;

    /// <summary>The largest logo, in bytes: 200 KB.</summary>
    public const int MaxLogoBytes = 200 * 1024;

    public const string Png = "image/png";
    public const string Jpeg = "image/jpeg";
    public const string WebP = "image/webp";

    /// <summary>The logo's accepted types. Never SVG: it can carry scripts.</summary>
    public static IReadOnlyList<string> LogoTypes { get; } = [Png, Jpeg, WebP];

    /// <summary>Whether <paramref name="value"/> is <c>#RRGGBB</c>: nothing else may reach a style sheet.</summary>
    public static bool IsAccentColor(string? value) => value is not null && AccentColorFormat().IsMatch(value);

    /// <summary>
    /// The text color on <paramref name="accentColor"/>: black or white, whichever contrasts more, by WCAG 2's relative luminance.
    /// </summary>
    public static string AccentTextFor(string accentColor)
    {
        if (!IsAccentColor(accentColor))
            throw new ArgumentException("The color isn't #RRGGBB.", nameof(accentColor));

        var luminance = 0.2126 * Linear(accentColor, 1) + 0.7152 * Linear(accentColor, 3) + 0.0722 * Linear(accentColor, 5);
        var withWhite = 1.05 / (luminance + 0.05);
        var withBlack = (luminance + 0.05) / 0.05;
        return withWhite >= withBlack ? "#ffffff" : "#000000";
    }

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

    private static double Linear(string color, int start)
    {
        var channel = int.Parse(color.AsSpan(start, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture) / 255.0;
        return channel <= 0.04045 ? channel / 12.92 : Math.Pow((channel + 0.055) / 1.055, 2.4);
    }

    // \z, not $: $ also matches before a final line break.
    [GeneratedRegex(@"^#[0-9A-Fa-f]{6}\z")]
    private static partial Regex AccentColorFormat();
}
