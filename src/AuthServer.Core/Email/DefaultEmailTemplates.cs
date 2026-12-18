using System.Globalization;
using AuthServer.Core.Localization;

namespace AuthServer.Core.Email;

/// <summary>
/// AuthServer's own templates and words for emails, from its resources (ADR-0016). Read in the language asked for, never the
/// thread's: emails go in their recipient's language, whoever sends them.
/// </summary>
internal static class DefaultEmailTemplates
{
    public static (string Subject, string Body) For(string message, string language)
    {
        if (!EmailMessages.Exists(message))
            throw new ArgumentOutOfRangeException(nameof(message));
        var culture = Languages.Culture(language);
        return (Text(message + "_subject", culture), Text(message + "_body", culture));
    }

    internal static string Text(string key, CultureInfo culture) =>
        Resources.EmailTexts.ResourceManager.GetString(key, culture) ?? throw new InvalidOperationException($"The email text '{key}' is missing.");
}
