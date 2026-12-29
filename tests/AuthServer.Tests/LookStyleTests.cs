using System.Runtime.CompilerServices;
using System.Text.RegularExpressions;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;

namespace AuthServer.Tests;

/// <summary>ADR-0037: a look reaches pages as the variables of AuthServer's style sheet, which has the same values as Core's own look.</summary>
public sealed partial class LookStyleTests
{
    private static readonly string StyleSheet = File.ReadAllText(PathOf("src/AuthServer.AspNetCore/wwwroot/css/authserver.css"));

    [Fact]
    public void The_style_sheet_has_the_colors_of_AuthServer_s_own_look()
    {
        var root = Root().Match(StyleSheet).Groups[1].Value;
        var written = Declaration().Matches(root).ToDictionary(match => match.Groups[1].Value, match => match.Groups[2].Value);

        foreach (var (name, value) in LookStyle.Variables(Look.BuiltIn.Colors))
            Assert.Equal((name, value), (name, written.GetValueOrDefault(name)));
        Assert.Equal($"{Look.BuiltIn.CornerRadius}px", written["--radius"]);
    }

    /// <summary>A color written anywhere else would stay as it is in every theme: unreadable in a dark one.</summary>
    [Fact]
    public void Colors_and_corners_go_through_the_variables_everywhere_but_behind_a_qr_code_and_an_email()
    {
        var rules = Root().Replace(StyleSheet, string.Empty).Split('\n');

        var colors = rules.Where(line => Color().IsMatch(line)).ToList();
        Assert.Equal(2, colors.Count);
        Assert.All(colors, line => Assert.Matches(@"^\.(qr img|preview) \{.*background: #ffffff;", line));
        Assert.DoesNotContain(rules, line => Regex.IsMatch(line, @"border-radius: \d"));
    }

    [Fact]
    public void AuthServer_s_own_look_needs_no_style() => Assert.Null(LookStyle.Css(Look.BuiltIn));

    [Fact]
    public void A_tenant_s_accent_color_alone_changes_buttons_and_links() =>
        Assert.Equal(
            ":root { --accent: #ffd400; --accent-text: #000000; --link: #7e6f1b; }",
            LookStyle.Css(LookOf(theme: null, accent: "#ffd400")));

    [Fact]
    public void A_theme_changes_what_differs_and_its_dark_colors_wait_for_who_asks()
    {
        var theme = new Theme(
            "harbor",
            new ThemeColors { Accent = "#0b6e4f", Background = "#eef4f1" },
            new ThemeColors { Accent = "#0b6e4f", Background = "#101614", Surface = "#18211e", Text = "#e4ece8", Muted = "#a2b0aa", Border = "#34413c" },
            ["Trebuchet MS", "sans-serif"],
            CornerRadius: 2);

        var link = Palette.From(theme.DarkColors!, null).Link;
        Assert.Equal(
            ":root { --background: #eef4f1; --accent: #0b6e4f; --link: #0b6e4f; --font: 'Trebuchet MS', sans-serif; --radius: 2px; } " +
            "@media (prefers-color-scheme: dark) { :root { color-scheme: dark; --text: #e4ece8; --muted: #a2b0aa; --border: #34413c; " +
            $"--surface: #18211e; --background: #101614; --link: {link}; --danger: #ff9b8f; --danger-text: #000000; " +
            "--danger-surface: #3f1d1a; --success-surface: #173325; --plate: #ffffff; --plate-padding: 0.25rem 0.5rem; } }",
            LookStyle.Css(LookOf(theme)));
    }

    /// <summary>A theme may be dark for everyone, with light colors for no one.</summary>
    [Fact]
    public void A_dark_theme_without_a_variant_is_dark_for_everyone()
    {
        var css = LookStyle.Css(LookOf(new Theme("night", new ThemeColors
        {
            Accent = "#7aa2ff",
            Background = "#141821",
            Surface = "#1d2330",
            Text = "#e6e9ef",
            Muted = "#a3adbd",
            Border = "#3a4252",
        })));

        Assert.StartsWith(":root { color-scheme: dark; ", css);
        Assert.DoesNotContain("@media", css);
    }

    private static Look LookOf(Theme? theme, string? accent = null) =>
        new ThemeCatalog(theme is null ? [] : [theme]).LookOf(
            new CurrentTenant(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed) { Theme = theme?.Name, AccentColor = accent });

    private static string PathOf(string file, [CallerFilePath] string here = "") =>
        Path.Combine(Path.GetDirectoryName(here)!, "..", "..", file);

    [GeneratedRegex(@":root \{([^}]*)\}")]
    private static partial Regex Root();

    [GeneratedRegex(@"^\s*([a-z-]+): ([^;]+);", RegexOptions.Multiline)]
    private static partial Regex Declaration();

    [GeneratedRegex(@"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(")]
    private static partial Regex Color();
}
