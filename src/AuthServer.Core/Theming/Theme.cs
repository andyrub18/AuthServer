namespace AuthServer.Core.Theming;

/// <summary>
/// A named look that operators define and pick for tenants (ADR-0037): checked values, never CSS or HTML.
/// <see cref="ThemeCatalog"/> checks them, and refuses a theme whose text can't be read.
/// </summary>
/// <param name="Name">A slug, unique on the server.</param>
/// <param name="Colors">The colors, on pages and in emails.</param>
/// <param name="DarkColors">For people whose system asks for dark, on pages; null for <paramref name="Colors"/> there too.</param>
/// <param name="Fonts">Fonts of the person's device, in order, or CSS's generic names; empty for AuthServer's own.</param>
/// <param name="CornerRadius">In pixels, of cards. Fields and buttons have two less.</param>
public sealed record Theme(
    string Name, ThemeColors Colors, ThemeColors? DarkColors = null, IReadOnlyList<string>? Fonts = null, int CornerRadius = Theme.DefaultCornerRadius)
{
    public const int DefaultCornerRadius = 8;
    public const int MaxCornerRadius = 16;
    public const int MaxFonts = 5;
    public const int MaxFontNameLength = 64;

    /// <summary>The name of the theme of tenants that have none, if operators define one.</summary>
    public const string DefaultName = "default";

    /// <summary>AuthServer's own look, as its style sheet has it.</summary>
    internal static Theme BuiltIn { get; } = new("authserver", new ThemeColors());

    public IReadOnlyList<string> Fonts { get; init; } = Fonts ?? [];
}

/// <summary>The colors that a theme sets, each <c>#RRGGBB</c>. The values here are AuthServer's own.</summary>
public sealed record ThemeColors
{
    /// <summary>Buttons, and links in a shade of it that reads. A tenant's own accent color replaces it.</summary>
    public string Accent { get; init; } = "#2457c5";

    /// <summary>The page behind everything.</summary>
    public string Background { get; init; } = "#f4f5f7";

    /// <summary>Cards, fields and the top bar.</summary>
    public string Surface { get; init; } = "#ffffff";

    public string Text { get; init; } = "#1d2330";

    /// <summary>Hints and other text of less weight.</summary>
    public string Muted { get; init; } = "#5d6675";

    public string Border { get; init; } = "#d9dde4";

    internal IEnumerable<(string Name, string Value)> All() =>
    [
        (nameof(Accent), Accent), (nameof(Background), Background), (nameof(Surface), Surface),
        (nameof(Text), Text), (nameof(Muted), Muted), (nameof(Border), Border),
    ];
}
