using System.Globalization;
using System.Text;
using AuthServer.Core.Theming;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>
/// A look as the CSS variables of AuthServer's style sheet (ADR-0037). It writes only those that differ from the style sheet's own
/// values, so a tenant without a theme or an accent color needs none.
/// </summary>
internal static class LookStyle
{
    private const string WhitePlate = "#ffffff";

    /// <summary>
    /// What goes into the page's <c>style</c> element, or null when the style sheet says it all. As it is, never encoded: a
    /// <c>style</c> element reads no character references. <see cref="Look"/> holds only checked colors, names and numbers.
    /// </summary>
    public static string? Css(Look look)
    {
        ArgumentNullException.ThrowIfNull(look);

        var light = Variables(look.Colors).ToList();
        var css = new StringBuilder();
        List<(string, string)> root = [.. light.Except(Variables(Look.BuiltIn.Colors))];
        if (look.FontFamily is { } fonts)
            root.Add(("--font", fonts));
        if (look.CornerRadius != Look.BuiltIn.CornerRadius)
            root.Add(("--radius", string.Create(CultureInfo.InvariantCulture, $"{look.CornerRadius}px")));
        if (root.Count > 0)
            css.Append(Rule(root));

        if (look.DarkColors is { } colors && Variables(colors).Except(light).ToList() is { Count: > 0 } dark)
            css.Append(css.Length > 0 ? " " : string.Empty).Append("@media (prefers-color-scheme: dark) { ").Append(Rule(dark)).Append(" }");

        return css.Length > 0 ? css.ToString() : null;
    }

    /// <summary>Every color of the style sheet, by its variable; the browser's own controls and the logo's plate follow the surface.</summary>
    internal static IEnumerable<(string Name, string Value)> Variables(Palette colors) =>
    [
        ("color-scheme", colors.IsDark ? "dark" : "light"),
        ("--text", colors.Text),
        ("--muted", colors.Muted),
        ("--border", colors.Border),
        ("--surface", colors.Surface),
        ("--background", colors.Background),
        ("--accent", colors.Accent),
        ("--accent-text", colors.AccentText),
        ("--link", colors.Link),
        ("--danger", colors.Danger),
        ("--danger-text", colors.DangerText),
        ("--danger-surface", colors.DangerSurface),
        ("--success-surface", colors.SuccessSurface),
        ("--plate", colors.IsDark ? WhitePlate : "transparent"),
        ("--plate-padding", colors.IsDark ? "0.25rem 0.5rem" : "0"),
    ];

    private static string Rule(IEnumerable<(string Name, string Value)> variables) =>
        $":root {{ {string.Join(' ', variables.Select(variable => $"{variable.Name}: {variable.Value};"))} }}";
}
