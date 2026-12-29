using System.Globalization;
using System.Text.RegularExpressions;

namespace AuthServer.Core.Theming;

/// <summary>Colors as <c>#RRGGBB</c>, and how well one reads on another, by WCAG 2's formula (ADR-0037).</summary>
public static partial class ColorContrast
{
    /// <summary>What WCAG's level AA asks between text and what is behind it. A threshold: 4.499 doesn't pass.</summary>
    public const double Minimum = 4.5;

    private const string White = "#ffffff";
    private const string Black = "#000000";

    /// <summary>Whether <paramref name="value"/> is <c>#RRGGBB</c>: nothing else may reach a style sheet.</summary>
    public static bool IsColor(string? value) => value is not null && ColorFormat().IsMatch(value);

    /// <summary>From 1 (the same color) to 21 (black and white), in either order.</summary>
    public static double Ratio(string one, string other)
    {
        var (first, second) = (Luminance(one), Luminance(other));
        return (Math.Max(first, second) + 0.05) / (Math.Min(first, second) + 0.05);
    }

    /// <summary>Black or white, whichever reads better on <paramref name="color"/>.</summary>
    public static string TextOn(string color) => IsDark(color) ? White : Black;

    /// <summary>Whether white reads better on <paramref name="color"/> than black.</summary>
    public static bool IsDark(string color) => Ratio(color, White) >= Ratio(color, Black);

    /// <summary>
    /// <paramref name="color"/>, mixed with <paramref name="text"/> only as much as it needs to read on every one of
    /// <paramref name="backgrounds"/>. At worst it's <paramref name="text"/> itself, which the caller knows to read on them.
    /// </summary>
    public static string Readable(string color, string text, params ReadOnlySpan<string> backgrounds)
    {
        for (var percent = 0; percent < 100; percent++)
        {
            var mixed = Mix(color, text, percent);
            var reads = true;
            foreach (var background in backgrounds)
                reads &= Ratio(mixed, background) >= Minimum;
            if (reads)
                return mixed;
        }

        return text;
    }

    private static string Mix(string color, string text, int percent)
    {
        return percent == 0 ? color : $"#{Mixed(1):x2}{Mixed(3):x2}{Mixed(5):x2}";

        int Mixed(int start) => (Channel(color, start) * (100 - percent) + Channel(text, start) * percent + 50) / 100;
    }

    private static double Luminance(string color)
    {
        if (!IsColor(color))
            throw new ArgumentException("The color isn't #RRGGBB.", nameof(color));

        return 0.2126 * Linear(Channel(color, 1)) + 0.7152 * Linear(Channel(color, 3)) + 0.0722 * Linear(Channel(color, 5));
    }

    private static int Channel(string color, int start) => int.Parse(color.AsSpan(start, 2), NumberStyles.HexNumber, CultureInfo.InvariantCulture);

    private static double Linear(int channel)
    {
        var value = channel / 255.0;
        return value <= 0.04045 ? value / 12.92 : Math.Pow((value + 0.055) / 1.055, 2.4);
    }

    // \z, not $: $ also matches before a final line break.
    [GeneratedRegex(@"^#[0-9A-Fa-f]{6}\z")]
    private static partial Regex ColorFormat();
}
