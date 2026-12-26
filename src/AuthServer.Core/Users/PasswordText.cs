using System.Globalization;
using System.Text;

namespace AuthServer.Core.Users;

/// <summary>
/// A password's text as AuthServer compares and hashes it (ADR-0024). An accented letter is one character on some devices and a letter
/// followed by its accent on others: NFC makes them the same.
/// </summary>
internal static class PasswordText
{
    /// <summary>
    /// The most marks (accents and the like) that may follow each other: Unicode's own limit for text read as a stream (UAX #15). No
    /// language comes near it.
    /// </summary>
    public const int MostMarks = 30;

    /// <summary>
    /// <paramref name="text"/> in NFC, or null when it can't be: it isn't valid Unicode text, or more than <see cref="MostMarks"/> marks
    /// follow each other. NFC sorts such a run in a time that grows with the square of its length: a sign-in with 200,000 of them, from
    /// anyone, took 30 seconds.
    /// </summary>
    public static string? Normalize(string text)
    {
        if (HasTooManyMarks(text))
            return null;

        try
        {
            return text.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// <paramref name="text"/> without the digits, symbols and spaces at its two ends: from its first letter to its last, with that
    /// one's marks. Empty when it has no letter.
    /// </summary>
    public static string WithoutEnds(string text)
    {
        int start = -1, end = 0, at = 0;
        var afterLetter = false;
        foreach (var rune in text.EnumerateRunes())
        {
            var isLetter = Rune.IsLetter(rune);
            if (isLetter && start < 0)
                start = at;

            at += rune.Utf16SequenceLength;
            afterLetter = isLetter || (afterLetter && IsMark(rune));
            if (afterLetter)
                end = at;
        }

        return start < 0 ? string.Empty : text[start..end];
    }

    /// <summary><paramref name="text"/> without its spaces, punctuation and symbols, so <c>acme-travel</c> is <c>acmetravel</c>.</summary>
    public static string WithoutSeparators(string text)
    {
        var kept = new StringBuilder(text.Length);
        foreach (var rune in text.EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(rune) || IsMark(rune))
                kept.Append(rune);
        }

        return kept.ToString();
    }

    /// <summary>The number of Unicode code points: an emoji counts one, whatever .NET stores it in.</summary>
    public static int Length(string text) => text.EnumerateRunes().Count();

    private static bool HasTooManyMarks(string text)
    {
        var marks = 0;
        foreach (var rune in text.EnumerateRunes())
        {
            // A character .NET doesn't know may be a mark for the system's ICU, which does the sorting and may be newer.
            marks = IsMark(rune) || Rune.GetUnicodeCategory(rune) is UnicodeCategory.OtherNotAssigned ? marks + 1 : 0;
            if (marks > MostMarks)
                return true;
        }

        return false;
    }

    private static bool IsMark(Rune rune) => Rune.GetUnicodeCategory(rune) is
        UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark;
}
