namespace AuthServer.Core.Localization;

/// <summary>How long something lasts, in words, in a shipped language (ADR-0016): "7 days", "1 heure", "30 minit".</summary>
public static class Durations
{
    /// <summary>Whole days, else whole hours, else minutes, rounded up; at least 1 minute.</summary>
    public static string Describe(TimeSpan duration, string language)
    {
        var culture = Languages.Culture(language);
        var minutes = Math.Max(1, (long)Math.Ceiling(duration.TotalMinutes));
        var (count, unit) = minutes % (24 * 60) == 0 ? (minutes / (24 * 60), "days")
            : minutes % 60 == 0 ? (minutes / 60, "hours")
            : (minutes, "minutes");
        var key = $"duration_{unit}_{(IsOne(count, language) ? "one" : "other")}";
        var text = Resources.EmailTexts.ResourceManager.GetString(key, culture) ?? throw new InvalidOperationException($"The text '{key}' is missing.");
        return string.Format(culture, text, count);
    }

    // The plural forms the texts have: French counts 0 as singular, as CLDR does; Creole doesn't inflect, so both forms are alike.
    private static bool IsOne(long count, string language) => language == Languages.French ? count is 0 or 1 : count == 1;
}
