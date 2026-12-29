namespace AuthServer.Core.Theming;

/// <summary>
/// Every color of a page or an email (ADR-0037): a theme's, the tenant's own accent color over it, what is computed from them, and
/// AuthServer's own for errors and success, which no theme changes, so that a warning looks like one.
/// </summary>
public sealed record Palette
{
    private Palette(ThemeColors colors, string accent)
    {
        Background = colors.Background;
        Surface = colors.Surface;
        Text = colors.Text;
        Muted = colors.Muted;
        Border = colors.Border;
        Accent = accent;
        AccentText = ColorContrast.TextOn(accent);
        Link = ColorContrast.Readable(accent, colors.Text, colors.Surface, colors.Background);
        IsDark = ColorContrast.IsDark(colors.Surface);
        (Danger, DangerText, DangerSurface, SuccessSurface) = StatusColors(IsDark);
    }

    public string Background { get; }

    public string Surface { get; }

    public string Text { get; }

    public string Muted { get; }

    public string Border { get; }

    /// <summary>Buttons, exactly as the tenant or the theme chose it.</summary>
    public string Accent { get; }

    /// <summary>Black or white, on <see cref="Accent"/>.</summary>
    public string AccentText { get; }

    /// <summary>Links and the outline of the field in use: <see cref="Accent"/>, or the shade of it that reads on this look.</summary>
    public string Link { get; }

    /// <summary>Error messages, and buttons that can't be undone.</summary>
    public string Danger { get; }

    /// <summary>On a <see cref="Danger"/> button.</summary>
    public string DangerText { get; }

    public string DangerSurface { get; }

    public string SuccessSurface { get; }

    /// <summary>Whether cards and the top bar are dark: the browser's own controls follow, and the logo gets a white plate.</summary>
    public bool IsDark { get; }

    /// <param name="colors">Checked by <see cref="ThemeCatalog"/>.</param>
    /// <param name="accentColor">The tenant's own (ADR-0016), or null.</param>
    /// <exception cref="ArgumentException">A color isn't <c>#RRGGBB</c>: nothing else may reach a style sheet.</exception>
    public static Palette From(ThemeColors colors, string? accentColor)
    {
        ArgumentNullException.ThrowIfNull(colors);
        if (!colors.All().All(color => ColorContrast.IsColor(color.Value)))
            throw new ArgumentException("A color isn't #RRGGBB.", nameof(colors));

        return new Palette(colors, accentColor ?? colors.Accent);
    }

    /// <summary>What must read on what, for <paramref name="colors"/>, with the names an operator knows them by.</summary>
    internal static IEnumerable<(string What, string Color, string Where, string Behind)> TextPairs(ThemeColors colors)
    {
        var (danger, _, _, success) = StatusColors(ColorContrast.IsDark(colors.Surface));
        return
        [
            (nameof(Text), colors.Text, nameof(Surface), colors.Surface),
            (nameof(Text), colors.Text, nameof(Background), colors.Background),
            (nameof(Text), colors.Text, "the color of success messages", success),
            (nameof(Muted), colors.Muted, nameof(Surface), colors.Surface),
            (nameof(Muted), colors.Muted, nameof(Background), colors.Background),
            ("the color of errors", danger, nameof(Surface), colors.Surface),
            ("the color of errors", danger, nameof(Background), colors.Background),
        ];
    }

    private static (string Danger, string DangerText, string DangerSurface, string SuccessSurface) StatusColors(bool dark) => dark
        ? ("#ff9b8f", "#000000", "#3f1d1a", "#173325")
        : ("#b42318", "#ffffff", "#fdecea", "#e8f5ee");
}
