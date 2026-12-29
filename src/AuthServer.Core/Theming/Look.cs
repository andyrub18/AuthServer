namespace AuthServer.Core.Theming;

/// <summary>
/// What a tenant's pages and emails look like (ADR-0037): its theme with its own accent color over it. Only
/// <see cref="ThemeCatalog"/> makes one, from checked values, so they can go into a style sheet as they are.
/// </summary>
public sealed record Look
{
    private Look(Theme theme, string? accentColor)
    {
        Colors = Palette.From(theme.Colors, accentColor);
        DarkColors = theme.DarkColors is { } dark ? Palette.From(dark, accentColor) : null;
        FontFamily = theme.Fonts.Count == 0 ? null : string.Join(", ", theme.Fonts.Select(ThemeFonts.Css));
        CornerRadius = theme.CornerRadius;
    }

    /// <summary>The look of a server without themes, for a tenant without an accent color.</summary>
    public static Look BuiltIn { get; } = new(Theme.BuiltIn, accentColor: null);

    /// <summary>On pages and in emails.</summary>
    public Palette Colors { get; }

    /// <summary>On pages, for people whose system asks for dark; null when the look has no dark variant.</summary>
    public Palette? DarkColors { get; }

    /// <summary>The value of CSS's <c>font-family</c>, with <c>'</c> around names; null for AuthServer's own fonts.</summary>
    public string? FontFamily { get; }

    /// <summary>In pixels, of cards.</summary>
    public int CornerRadius { get; }

    /// <summary>In pixels, of fields and buttons.</summary>
    public int SmallCornerRadius => Math.Max(0, CornerRadius - 2);

    /// <param name="theme">One of <see cref="ThemeCatalog"/>'s, which it checked, or AuthServer's own.</param>
    internal static Look Of(Theme theme, string? accentColor) => new(theme, accentColor);
}
