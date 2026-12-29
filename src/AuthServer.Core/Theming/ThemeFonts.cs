using System.Text.RegularExpressions;

namespace AuthServer.Core.Theming;

/// <summary>The fonts that a theme may name (ADR-0037): those of the person's device, or CSS's generic names. No file is ever loaded.</summary>
internal static partial class ThemeFonts
{
    /// <summary>CSS's own names, written without quotes.</summary>
    public static IReadOnlyList<string> Generic { get; } = ["serif", "sans-serif", "monospace", "system-ui"];

    /// <summary>Whether it's a generic name, or a font's made of letters (a to z), digits, spaces and hyphens: nothing that ends a quoted name.</summary>
    public static bool IsName(string? font) => font is { Length: <= Theme.MaxFontNameLength } && NameFormat().IsMatch(font);

    /// <summary>As CSS takes it.</summary>
    public static string Css(string font)
    {
        if (!IsName(font))
            throw new ArgumentException("It isn't a font's name.", nameof(font));

        return Generic.FirstOrDefault(generic => string.Equals(generic, font, StringComparison.OrdinalIgnoreCase)) ?? $"'{font}'";
    }

    [GeneratedRegex(@"^[A-Za-z0-9][A-Za-z0-9 -]*\z")]
    private static partial Regex NameFormat();
}
