using System.Collections;
using System.Globalization;
using System.Resources;
using System.Text.RegularExpressions;
using AuthServer.Core.Localization;

namespace AuthServer.Tests;

/// <summary>ADR-0016: matching a language tag, durations in words, and resources complete in every shipped language.</summary>
public sealed partial class LocalizationTests
{
    [Theory]
    [InlineData("fr", "fr")]
    [InlineData("fr-CA", "fr")]
    [InlineData("FR-ca", "fr")]
    [InlineData("ht-HT", "ht")]
    [InlineData(" ht ", "ht")]
    [InlineData("en-US", null)]
    [InlineData("es", null)]
    [InlineData("", null)]
    [InlineData(null, null)]
    public void A_tag_matches_an_enabled_language_whole_or_by_its_primary_subtag(string? tag, string? expected) =>
        Assert.Equal(expected, Languages.Match(tag, ["fr", "ht"]));

    [Fact]
    public void Languages_are_kept_once_in_the_shipped_order_and_unknown_ones_refused()
    {
        Assert.Equal(["en", "fr", "ht"], Languages.Normalize(["ht", "en", "fr", "ht"]));
        Assert.Null(Languages.Normalize(["en", "es"]));
        Assert.Null(Languages.Normalize(["EN"]));
    }

    [Theory]
    [InlineData(60, "en", "1 hour")]
    [InlineData(180, "en", "3 hours")]
    [InlineData(30, "en", "30 minutes")]
    [InlineData(90, "en", "90 minutes")]
    [InlineData(1, "en", "1 minute")]
    [InlineData(1440, "en", "1 day")]
    [InlineData(10080, "en", "7 days")]
    [InlineData(60, "fr", "1 heure")]
    [InlineData(120, "fr", "2 heures")]
    [InlineData(10080, "fr", "7 jours")]
    [InlineData(60, "ht", "1 èdtan")]
    [InlineData(120, "ht", "2 èdtan")]
    [InlineData(10080, "ht", "7 jou")]
    public void A_duration_is_written_in_the_language_with_its_plural_forms(int minutes, string language, string words) =>
        Assert.Equal(words, Durations.Describe(TimeSpan.FromMinutes(minutes), language));

    [Fact]
    public void Creole_texts_come_from_their_own_resources_not_english_ones()
    {
        // MSBuild builds no satellite assembly for "ht" without the project file's metadata: Creole would fall back to English.
        var ht = Languages.Culture("ht");
        Assert.Equal("Konekte", AspNetCore.Resources.PageTexts.ResourceManager.GetString(nameof(AspNetCore.Resources.PageTexts.Login_Title), ht));
        Assert.Equal("Konfigire kont ou", Core.Resources.EmailTexts.ResourceManager.GetString("invitation_subject", ht));
        Assert.Equal("Connexion", AspNetCore.Resources.PageTexts.ResourceManager.GetString(nameof(AspNetCore.Resources.PageTexts.Login_Title), Languages.Culture("fr")));
    }

    public static TheoryData<string, string> Translations()
    {
        var data = new TheoryData<string, string>();
        foreach (var resources in new[] { nameof(AspNetCore.Resources.PageTexts), nameof(Core.Resources.EmailTexts) })
        {
            foreach (var language in Languages.Shipped.Where(language => language != Languages.English))
                data.Add(resources, language);
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(Translations))]
    public void Every_text_exists_in_every_language_with_the_same_placeholders(string resources, string language)
    {
        var manager = resources == nameof(AspNetCore.Resources.PageTexts) ? AspNetCore.Resources.PageTexts.ResourceManager : Core.Resources.EmailTexts.ResourceManager;
        var english = Texts(manager, CultureInfo.InvariantCulture);
        var translated = Texts(manager, Languages.Culture(language));

        Assert.Equal(english.Keys.Order(StringComparer.Ordinal), translated.Keys.Order(StringComparer.Ordinal));
        foreach (var (key, text) in english)
        {
            Assert.False(string.IsNullOrWhiteSpace(translated[key]), $"{key} is empty in {language}.");
            Assert.True(
                Placeholders(text).SequenceEqual(Placeholders(translated[key])),
                $"{key} in {language} has other placeholders than in English.");
        }
    }

    // Only the resources of that culture itself, without falling back to the neutral ones.
    private static Dictionary<string, string> Texts(ResourceManager manager, CultureInfo culture)
    {
        var set = manager.GetResourceSet(culture, createIfNotExists: true, tryParents: false)
            ?? throw new InvalidOperationException($"No resources for '{culture.Name}'.");
        return set.Cast<DictionaryEntry>().ToDictionary(entry => (string)entry.Key, entry => (string)entry.Value!, StringComparer.Ordinal);
    }

    // {0}, {1}… for the pages; {{tenant}}, {{link}}… for the emails. Their order may differ between languages; their set may not.
    private static IEnumerable<string> Placeholders(string text) =>
        Placeholder().Matches(text).Select(match => match.Value).Order(StringComparer.Ordinal);

    [GeneratedRegex(@"\{\{[^{}]*\}\}|\{\d+\}")]
    private static partial Regex Placeholder();
}
