using System.Collections.Concurrent;
using System.Globalization;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Theming;

/// <summary>
/// The server's themes (ADR-0037), and the one place that says which look a tenant has. Its themes are checked: nothing but a color, a
/// font's name or a number reaches a style sheet, and text can be read.
/// </summary>
public sealed partial class ThemeCatalog
{
    private readonly Dictionary<string, Theme> _themes;
    private readonly ILogger<ThemeCatalog>? _logger;
    // What was logged already: a tenant's missing theme, or its unusable accent color (null).
    private readonly ConcurrentDictionary<(Guid Tenant, string? Theme), bool> _logged = [];

    /// <exception cref="ArgumentException">A theme has a problem: see <see cref="Problems"/>.</exception>
    public ThemeCatalog(IReadOnlyList<Theme> themes, ILogger<ThemeCatalog>? logger = null)
    {
        if (Problems(themes) is { Count: > 0 } problems)
            throw new ArgumentException(string.Join(' ', problems), nameof(themes));

        _themes = themes.ToDictionary(theme => theme.Name, StringComparer.Ordinal);
        _logger = logger;
        Names = [.. themes.Select(theme => theme.Name).Order(StringComparer.Ordinal)];
    }

    /// <summary>The themes' names, in order.</summary>
    public IReadOnlyList<string> Names { get; }

    public bool Has(string? name) => name is not null && _themes.ContainsKey(name);

    /// <summary>
    /// The look of <paramref name="tenant"/>: its theme, else the one named <see cref="Theme.DefaultName"/>, else AuthServer's own, with
    /// the tenant's accent color over it. A theme that is gone counts as none, and so does a stored accent color that isn't one: a look never
    /// stops a sign-in. Null is a page outside any tenant.
    /// </summary>
    public Look LookOf(CurrentTenant? tenant)
    {
        if (tenant?.Theme is { } name && !_themes.ContainsKey(name) && _logged.TryAdd((tenant.Id, name), true) && _logger is { } logger)
            LogMissing(logger, tenant.Id, name);

        var theme = _themes.GetValueOrDefault(tenant?.Theme ?? Theme.DefaultName) ?? _themes.GetValueOrDefault(Theme.DefaultName);
        var accent = tenant?.AccentColor;
        if (accent is not null && !ColorContrast.IsColor(accent))
        {
            // Only a change made in the database itself can store one: the services check it.
            if (_logged.TryAdd((tenant!.Id, null), true) && _logger is { } log)
                LogAccentColor(log, tenant.Id);
            accent = null;
        }

        return theme is null && accent is null ? Look.BuiltIn : Look.Of(theme ?? Theme.BuiltIn, accent);
    }

    /// <summary>What's wrong with <paramref name="themes"/>, each problem with its theme and its value; empty when nothing is.</summary>
    public static IReadOnlyList<string> Problems(IReadOnlyList<Theme> themes)
    {
        ArgumentNullException.ThrowIfNull(themes);
        var problems = new List<string>();
        for (var index = 0; index < themes.Count; index++)
        {
            var theme = themes[index];
            if (!TenantService.IsSlug(theme.Name))
                problems.Add($"Theme {index} needs a Name of 2 to 63 characters: lowercase letters, digits, and hyphens inside.");
            else if (themes.Take(index).Any(other => other.Name == theme.Name))
                problems.Add($"Two themes have the name '{theme.Name}'.");

            var where = $"Theme '{theme.Name}'";
            problems.AddRange(ColorProblems(theme.Colors).Select(problem => $"{where}, Colors: {problem}"));
            if (theme.DarkColors is { } dark)
                problems.AddRange(ColorProblems(dark).Select(problem => $"{where}, DarkColors: {problem}"));
            if (theme.Fonts.Count > Theme.MaxFonts)
                problems.Add($"{where}, Fonts: at most {Theme.MaxFonts}.");
            if (!theme.Fonts.All(ThemeFonts.IsName))
                problems.Add($"{where}, Fonts: each is one font's name, of at most {Theme.MaxFontNameLength} letters (a to z), digits, spaces and hyphens.");
            if (theme.CornerRadius is < 0 or > Theme.MaxCornerRadius)
                problems.Add($"{where}, CornerRadius: from 0 to {Theme.MaxCornerRadius} pixels.");
        }

        return problems;
    }

    private static IEnumerable<string> ColorProblems(ThemeColors colors)
    {
        var malformed = colors.All().Where(color => !ColorContrast.IsColor(color.Value)).Select(color => color.Name).ToList();
        if (malformed.Count > 0)
            return malformed.Select(name => $"{name} must be a color written #RRGGBB.");

        // The ratio is cut, not rounded: 4.499 must not read as 4.5 in a message that refuses it.
        return
            from pair in Palette.TextPairs(colors)
            let ratio = ColorContrast.Ratio(pair.Color, pair.Behind)
            where ratio < ColorContrast.Minimum
            select string.Create(CultureInfo.InvariantCulture,
                $"{pair.What} ({pair.Color}) on {pair.Where} ({pair.Behind}) has a contrast of {Math.Floor(ratio * 100) / 100:0.00}:1, and text needs {ColorContrast.Minimum}:1.");
    }

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Tenant {TenantId} has the theme {Theme}, which AuthServer:Themes doesn't define: it has the look of a tenant without one.")]
    private static partial void LogMissing(ILogger logger, Guid tenantId, string theme);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Tenant {TenantId} has a stored accent color that isn't #RRGGBB: it has its theme's.")]
    private static partial void LogAccentColor(ILogger logger, Guid tenantId);
}
