using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthServer.Tests;

/// <summary>
/// ADR-0037: a theme is a list of checked values. Nothing but a color, a font's name or a number reaches a style sheet, text can be read
/// in every look a tenant can get, and a theme that is gone counts as none.
/// </summary>
public sealed class ThemeTests
{
    private static readonly ThemeColors Dark = new()
    {
        Accent = "#7aa2ff",
        Background = "#141821",
        Surface = "#1d2330",
        Text = "#e6e9ef",
        Muted = "#a3adbd",
        Border = "#3a4252",
    };

    private static readonly Theme Harbor = new("harbor", new ThemeColors { Accent = "#0b6e4f", Background = "#eef4f1" }, Dark, ["Verdana", "sans-serif"], 4);

    // What startup refuses

    public static TheoryData<string> NotValues { get; } =
    [
        "red", "", "#12345", "#1234567", "#12345g", "#123456\n", "#123456;", "#123456}body{display:none", "url(https://evil.example/x)",
        "</style><script>alert(1)</script>", "var(--text)", "#123456/*", "\\23 123456",
    ];

    [Theory]
    [MemberData(nameof(NotValues))]
    public void Startup_refuses_anything_but_a_color_in_every_color(string value)
    {
        foreach (var colors in new[] { "Colors", "DarkColors" })
        {
            foreach (var name in new[] { "Accent", "Background", "Surface", "Text", "Muted", "Border" })
            {
                var problem = Assert.Throws<InvalidOperationException>(() => Start(Complete(($"{colors}:{name}", value)))).Message;

                Assert.Contains("AuthServer:Themes", problem);
                Assert.Contains("'harbor'", problem);
                Assert.Contains(colors, problem);
                Assert.Contains(name, problem);
            }
        }
    }

    [Theory]
    [InlineData("Verdana'; background: url(https://evil.example/x)")]
    [InlineData("Verdana; color: red")]
    [InlineData("Verdana}")]
    [InlineData("</style>")]
    [InlineData("\"Verdana\"")]
    [InlineData("Verdana, serif")]
    [InlineData("Verdana\\")]
    [InlineData("Verdana\n")]
    [InlineData("var(--text)")]
    [InlineData(" ")]
    [InlineData("-apple-system")]
    public void Startup_refuses_anything_but_a_font_s_name(string font) =>
        Assert.Contains("'harbor', Fonts", Assert.Throws<InvalidOperationException>(() => Start(Complete(("Fonts:0", font)))).Message);

    [Fact]
    public void Startup_refuses_too_many_fonts_and_a_name_too_long()
    {
        var six = Enumerable.Range(0, 6).Select(index => ($"Fonts:{index}", "Verdana")).ToArray();

        Assert.Contains("at most 5", Assert.Throws<InvalidOperationException>(() => Start(Complete(six))).Message);
        Assert.Contains("Fonts", Assert.Throws<InvalidOperationException>(() => Start(Complete(("Fonts:0", new string('a', 65))))).Message);
        Start(Complete([.. six.Take(4), ("Fonts:4", new string('a', 64))]));
    }

    [Theory]
    [InlineData("-1")]
    [InlineData("17")]
    [InlineData("8px")]
    [InlineData("4;}body{display:none")]
    public void Startup_refuses_corners_that_aren_t_a_number_from_0_to_16(string corners) =>
        Assert.Contains("CornerRadius", Assert.Throws<InvalidOperationException>(() => Start(Complete(("CornerRadius", corners)))).Message);

    [Theory]
    [InlineData("Harbor")]
    [InlineData("a")]
    [InlineData("")]
    [InlineData("har bor")]
    [InlineData("</style>")]
    public void Startup_refuses_a_name_that_isn_t_a_slug(string name) =>
        Assert.Contains("needs a Name", Assert.Throws<InvalidOperationException>(() => Start(Complete(("Name", name)))).Message);

    [Fact]
    public void Startup_refuses_two_themes_with_one_name() =>
        Assert.Contains("Two themes have the name 'harbor'", Assert.Throws<InvalidOperationException>(() =>
            Start([.. Complete(), new("Themes:1:Name", "harbor")])).Message);

    [Fact]
    public void Startup_refuses_a_setting_it_doesn_t_know_since_the_theme_would_silently_lack_it()
    {
        Assert.Contains("Backgroud", Assert.Throws<InvalidOperationException>(() => Start(Complete(("Colors:Backgroud", "#ffffff")))).Message);
        Assert.Contains("Css", Assert.Throws<InvalidOperationException>(() => Start(Complete(("Css", "body { display: none }")))).Message);
    }

    [Fact]
    public void Startup_refuses_dark_colors_that_lack_one()
    {
        var problem = Assert.Throws<InvalidOperationException>(() =>
            Start([new("Themes:0:Name", "harbor"), new("Themes:0:DarkColors:Background", "#141821"), new("Themes:0:DarkColors:Text", "#e6e9ef")])).Message;

        Assert.Contains("'harbor', DarkColors: it needs Surface, Muted, Border too", problem);
    }

    [Fact]
    public void Startup_takes_a_theme_with_a_name_alone_and_one_with_every_setting()
    {
        var themes = Start([.. Complete(("Fonts:0", "Verdana"), ("Fonts:1", "Sans-Serif"), ("CornerRadius", "0")), new("Themes:1:Name", "plain")]);

        Assert.Equal(["harbor", "plain"], themes.Names);
        var harbor = themes.LookOf(TenantWith("harbor"));
        Assert.Equal(("'Verdana', sans-serif", 0, 0), (harbor.FontFamily, harbor.CornerRadius, harbor.SmallCornerRadius));
        Assert.Equal(("#0b6e4f", "#141821", "#0b6e4f"), (harbor.Colors.Accent, harbor.DarkColors!.Background, harbor.DarkColors.Accent));
        var plain = themes.LookOf(TenantWith("plain"));
        Assert.Equal(Look.BuiltIn, plain);
    }

    /// <summary>As an environment variable that isn't set to anything, or <c>null</c> in JSON.</summary>
    [Fact]
    public void Corners_set_to_nothing_are_AuthServer_s_own() =>
        Assert.Equal(8, Start([.. Complete(), new("Themes:0:CornerRadius", null)]).LookOf(TenantWith("harbor")).CornerRadius);

    [Fact]
    public void A_server_without_themes_starts() => Assert.Empty(Start([]).Names);

    // Contrast

    /// <summary>Each pair, right at the limit on white or black, then a shade past it: #767676 has 4.54:1 on white, #777777 4.48:1.</summary>
    [Theory]
    [InlineData("Text", "#767676", "#ffffff", true)]
    [InlineData("Text", "#777777", "#ffffff", false)]
    [InlineData("Muted", "#767676", "#ffffff", true)]
    [InlineData("Muted", "#777777", "#ffffff", false)]
    [InlineData("Muted", "#747474", "#000000", false)]
    [InlineData("Muted", "#757575", "#000000", true)]
    public void Text_must_have_4_5_to_1(string name, string color, string behind, bool passes)
    {
        // White under the success color's text would fail first for Text: a text that passes there is checked below.
        var text = ColorContrast.TextOn(behind);
        var colors = new ThemeColors { Background = behind, Surface = behind, Text = text, Muted = text };
        colors = name == "Text" ? colors with { Text = color } : colors with { Muted = color };

        var problems = ThemeCatalog.Problems([new Theme("harbor", colors)]).Where(problem => problem.Contains($"Colors: {name} (", StringComparison.Ordinal)
            && !problem.Contains("success", StringComparison.Ordinal)).ToList();

        Assert.Equal(passes ? 0 : 2, problems.Count);
        if (!passes)
        {
            Assert.All(problems, problem => Assert.Contains("and text needs 4.5:1", problem));
            Assert.Contains(problems, problem => problem.Contains("on Surface", StringComparison.Ordinal));
            Assert.Contains(problems, problem => problem.Contains("on Background", StringComparison.Ordinal));
        }
    }

    [Fact]
    public void A_ratio_just_under_the_limit_is_never_shown_as_the_limit()
    {
        var problem = ThemeCatalog.Problems([new Theme("harbor", new ThemeColors { Muted = "#777777" })])[0];

        Assert.Contains("Muted (#777777) on Surface (#ffffff) has a contrast of 4.47:1", problem);
    }

    [Fact]
    public void Text_must_read_on_success_messages_and_errors_on_the_theme_s_surfaces()
    {
        // A mid-tone surface, on which AuthServer's dark red can't be read, whatever the theme's text.
        var midtone = ThemeCatalog.Problems([new Theme("harbor", new ThemeColors { Surface = "#9a9a9a", Background = "#9a9a9a", Text = "#000000", Muted = "#000000" })]);
        var pale = ThemeCatalog.Problems([new Theme("harbor", new ThemeColors { Text = "#747474", Muted = "#000000", Background = "#ffffff" })]);

        Assert.Equal(2, midtone.Count(problem => problem.Contains("the color of errors", StringComparison.Ordinal)));
        Assert.Contains("the color of success messages", Assert.Single(pale));
    }

    [Fact]
    public void Dark_colors_are_checked_too()
    {
        var problems = ThemeCatalog.Problems([new Theme("harbor", new ThemeColors(), Dark with { Muted = "#5d6675" })]);

        Assert.Equal(2, problems.Count);
        Assert.All(problems, problem => Assert.StartsWith("Theme 'harbor', DarkColors: Muted (#5d6675) on ", problem));
    }

    [Fact]
    public void AuthServer_s_own_look_passes_its_own_checks() => Assert.Empty(ThemeCatalog.Problems([new Theme("own", new ThemeColors(), Dark)]));

    [Fact]
    public void Links_read_on_every_look_whatever_the_accent_color_and_buttons_keep_it()
    {
        // Every hue at several strengths, and the greys.
        int[] steps = [0x00, 0x33, 0x66, 0x99, 0xcc, 0xff];
        var accents = from red in steps from green in steps from blue in steps select $"#{red:x2}{green:x2}{blue:x2}";

        foreach (var accent in accents)
        {
            foreach (var colors in new[] { new ThemeColors(), Dark })
            {
                var palette = Palette.From(colors, accent);

                Assert.Equal(accent, palette.Accent);
                Assert.True(ColorContrast.Ratio(palette.Link, colors.Surface) >= 4.5, $"{palette.Link}, from {accent}, on {colors.Surface}");
                Assert.True(ColorContrast.Ratio(palette.Link, colors.Background) >= 4.5, $"{palette.Link}, from {accent}, on {colors.Background}");
                Assert.True(ColorContrast.Ratio(palette.AccentText, accent) >= 4.5, $"{palette.AccentText} on {accent}");
                // The accent color itself wherever it reads.
                if (ColorContrast.Ratio(accent, colors.Surface) >= 4.5 && ColorContrast.Ratio(accent, colors.Background) >= 4.5)
                    Assert.Equal(accent, palette.Link);
            }
        }
    }

    [Theory]
    [InlineData("#2457c5", "#2457c5")]
    [InlineData("#ffd400", "#7e6f1b")]
    [InlineData("#ffffff", "#6c7078")]
    public void A_pale_accent_color_gives_darker_links_in_AuthServer_s_own_look(string accent, string link) =>
        Assert.Equal(link, Palette.From(new ThemeColors(), accent).Link);

    [Fact]
    public void Errors_and_success_read_on_light_and_dark()
    {
        foreach (var palette in new[] { Palette.From(new ThemeColors(), null), Palette.From(Dark, null) })
        {
            Assert.True(ColorContrast.Ratio(palette.Danger, palette.DangerSurface) >= 4.5);
            Assert.True(ColorContrast.Ratio(palette.DangerText, palette.Danger) >= 4.5);
            Assert.True(ColorContrast.Ratio(palette.Text, palette.SuccessSurface) >= 4.5);
        }
    }

    [Theory]
    [InlineData("#000000", "#ffffff", 21)]
    [InlineData("#ffffff", "#ffffff", 1)]
    [InlineData("#767676", "#ffffff", 4.54)]
    [InlineData("#0000ff", "#ffffff", 8.59)]
    public void Contrast_is_wcag_s(string one, string other, double ratio)
    {
        Assert.Equal(ratio, ColorContrast.Ratio(one, other), 0.01);
        Assert.Equal(ColorContrast.Ratio(one, other), ColorContrast.Ratio(other, one));
    }

    [Fact]
    public void A_palette_never_takes_what_isn_t_a_color()
    {
        Assert.Throws<ArgumentException>(() => Palette.From(new ThemeColors(), "red}body{display:none"));
        Assert.Throws<ArgumentException>(() => Palette.From(new ThemeColors { Border = "red" }, null));
        Assert.Throws<ArgumentException>(() => new ThemeCatalog([new Theme("harbor", new ThemeColors { Muted = "red" })]));
    }

    // Which look a tenant has

    [Fact]
    public void A_tenant_has_its_theme_else_the_one_named_default_else_AuthServer_s_look()
    {
        var plain = new ThemeCatalog([Harbor]);
        var withDefault = new ThemeCatalog([Harbor, new Theme("default", new ThemeColors { Background = "#ffffff" })]);

        Assert.Equal("#eef4f1", plain.LookOf(TenantWith("harbor")).Colors.Background);
        Assert.Equal(Look.BuiltIn, plain.LookOf(TenantWith(null)));
        Assert.Equal(Look.BuiltIn, plain.LookOf(null));
        Assert.Equal("#eef4f1", withDefault.LookOf(TenantWith("harbor")).Colors.Background);
        Assert.Equal("#ffffff", withDefault.LookOf(TenantWith(null)).Colors.Background);
        Assert.Equal("#ffffff", withDefault.LookOf(null).Colors.Background);
    }

    [Fact]
    public void A_tenant_s_accent_color_replaces_the_theme_s_in_light_and_dark()
    {
        var look = new ThemeCatalog([Harbor]).LookOf(TenantWith("harbor", accent: "#8a1c7c"));

        Assert.Equal(("#8a1c7c", "#8a1c7c", "#8a1c7c"), (look.Colors.Accent, look.Colors.Link, look.DarkColors!.Accent));
        Assert.NotEqual("#8a1c7c", look.DarkColors.Link);
        Assert.Equal(("#eef4f1", "#141821"), (look.Colors.Background, look.DarkColors.Background));
    }

    [Fact]
    public void A_theme_that_is_gone_counts_as_none_and_is_logged_once_for_each_tenant()
    {
        var logger = new Logger();
        var themes = new ThemeCatalog([new Theme("default", new ThemeColors { Background = "#ffffff" })], logger);
        var (one, other) = (TenantWith("harbor"), TenantWith("harbor"));

        foreach (var tenant in new[] { one, one, other, one, TenantWith("default"), TenantWith(null) })
            Assert.Equal("#ffffff", themes.LookOf(tenant).Colors.Background);

        Assert.Equal(2, logger.Entries.Count);
        Assert.Contains(one.Id.ToString(), logger.Entries[0]);
        Assert.Contains(other.Id.ToString(), logger.Entries[1]);
        Assert.All(logger.Entries, entry => Assert.Contains("harbor", entry));
    }

    /// <summary>The services never store one: a change in the database itself could, and must stop nobody nor reach the page.</summary>
    [Theory]
    [InlineData("red;}")]
    [InlineData("")]
    [InlineData("#123456</style><script>")]
    public void A_stored_accent_color_that_isn_t_one_counts_as_none_and_is_logged_once(string stored)
    {
        var logger = new Logger();
        var themes = new ThemeCatalog([Harbor], logger);
        var tenant = TenantWith("harbor", accent: stored);

        Assert.Equal("#0b6e4f", themes.LookOf(tenant).Colors.Accent);
        Assert.Equal(Look.BuiltIn, themes.LookOf(TenantWith(null, accent: stored)));

        Assert.Equal(2, logger.Entries.Count);
        Assert.Contains(tenant.Id.ToString(), logger.Entries[0]);
    }

    private static CurrentTenant TenantWith(string? theme, string? accent = null) =>
        new(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed) { Theme = theme, AccentColor = accent };

    // A theme that passes, with some settings replaced.
    private static KeyValuePair<string, string?>[] Complete(params (string Name, string Value)[] changes)
    {
        var settings = new Dictionary<string, string?>
        {
            ["Name"] = "harbor",
            ["Colors:Accent"] = "#0b6e4f",
            ["DarkColors:Background"] = Dark.Background,
            ["DarkColors:Surface"] = Dark.Surface,
            ["DarkColors:Text"] = Dark.Text,
            ["DarkColors:Muted"] = Dark.Muted,
            ["DarkColors:Border"] = Dark.Border,
        };
        foreach (var (name, value) in changes)
            settings[name] = value;
        return [.. settings.Select(setting => new KeyValuePair<string, string?>($"Themes:0:{setting.Key}", setting.Value))];
    }

    // What AddAuthServer makes of the settings, as when the server starts.
    private static ThemeCatalog Start(IEnumerable<KeyValuePair<string, string?>> themes)
    {
        var services = new ServiceCollection();
        services.AddAuthServer(new ConfigurationBuilder()
            .AddInMemoryCollection([new("Credentials:Mode", "Ephemeral"), new("PublicOrigin", "https://id.example.test"), .. themes]).Build());
        return services.BuildServiceProvider().GetRequiredService<ThemeCatalog>();
    }

    private sealed class Logger : ILogger<ThemeCatalog>
    {
        public List<string> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add(formatter(state, exception));
    }
}
