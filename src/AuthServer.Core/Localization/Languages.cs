using System.Collections.Concurrent;
using System.Globalization;

namespace AuthServer.Core.Localization;

/// <summary>
/// The languages AuthServer's user pages and emails are written in (ADR-0016), and how a language tag finds the one a tenant
/// enables.
/// </summary>
public static class Languages
{
    public const string English = "en";
    public const string French = "fr";
    public const string HaitianCreole = "ht";

    /// <summary>The languages AuthServer ships, in the order pages list them.</summary>
    public static IReadOnlyList<string> Shipped { get; } = [English, French, HaitianCreole];

    private static readonly ConcurrentDictionary<string, CultureInfo> Cultures = new(StringComparer.Ordinal);

    public static bool IsShipped(string? language) => language is not null && Shipped.Contains(language, StringComparer.Ordinal);

    /// <summary>A language's name in that language, for the language picker.</summary>
    public static string NativeName(string language) => language switch
    {
        English => "English",
        French => "Français",
        HaitianCreole => "Kreyòl ayisyen",
        _ => throw new ArgumentOutOfRangeException(nameof(language)),
    };

    /// <summary>
    /// The language among <paramref name="enabled"/> that a BCP 47 tag names: the whole tag, else its primary subtag ("fr-CA" gives
    /// "fr", "ht-HT" gives "ht"). Case doesn't count. Null when none matches.
    /// </summary>
    public static string? Match(string? tag, IReadOnlyList<string> enabled)
    {
        ArgumentNullException.ThrowIfNull(enabled);
        if (string.IsNullOrWhiteSpace(tag))
            return null;

        var trimmed = tag.Trim();
        if (Find(trimmed, enabled) is { } whole)
            return whole;

        var dash = trimmed.IndexOf('-', StringComparison.Ordinal);
        return dash > 0 ? Find(trimmed[..dash], enabled) : null;
    }

    /// <summary>The culture of a shipped language, for its resources. ICU has no locale data for <c>ht</c>: its formats are ICU's defaults.</summary>
    public static CultureInfo Culture(string language)
    {
        if (!IsShipped(language))
            throw new ArgumentOutOfRangeException(nameof(language));
        return Cultures.GetOrAdd(language, CultureInfo.GetCultureInfo);
    }

    /// <summary>
    /// The shipped languages in <paramref name="languages"/>, each once, in <see cref="Shipped"/>'s order; null when one isn't
    /// shipped.
    /// </summary>
    public static List<string>? Normalize(IEnumerable<string> languages)
    {
        ArgumentNullException.ThrowIfNull(languages);
        var given = languages.ToList();
        return given.All(IsShipped) ? [.. Shipped.Where(given.Contains)] : null;
    }

    private static string? Find(string tag, IReadOnlyList<string> enabled)
    {
        foreach (var language in enabled)
        {
            if (string.Equals(language, tag, StringComparison.OrdinalIgnoreCase))
                return language;
        }

        return null;
    }
}
