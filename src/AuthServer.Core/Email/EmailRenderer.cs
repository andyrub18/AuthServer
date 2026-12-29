using System.Text;
using System.Text.Encodings.Web;
using System.Text.RegularExpressions;
using System.Text.Unicode;
using AuthServer.Core.Theming;

namespace AuthServer.Core.Email;

/// <summary>A tenant's look in its emails: its name, its logo's address, and its colors, fonts and corners (ADR-0037).</summary>
/// <param name="LogoUrl">An absolute URL, or null to show the name instead.</param>
public sealed record EmailLook(string TenantName, string? LogoUrl, Look Style);

public sealed record RenderedEmail(string Subject, string HtmlBody, string TextBody)
{
    /// <summary>The type's name alone, as <see cref="EmailMessage"/>'s: the bodies hold a link's secret, the subject may hold a name.</summary>
    public override string ToString() => nameof(RenderedEmail);
}

/// <summary>
/// Turns a template, written in plain text, into an email (ADR-0016). Substitution only, in one pass: no condition, loop, filter or
/// expression, and a value that holds <c>{{link}}</c> stays text. Every character the template and the values hold is
/// HTML-encoded: the only markup is AuthServer's layout, and the only link the real one.
/// </summary>
public static partial class EmailRenderer
{
    // Letters of every script stay as they are; markup characters are encoded.
    private static readonly HtmlEncoder Html = HtmlEncoder.Create(UnicodeRanges.All);

    // Mail clients know fewer names than browsers, such as system-ui: the list isn't the pages'.
    private const string DefaultFonts = "-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif";

    /// <param name="values">Each placeholder's value but <c>{{link}}</c>'s. A placeholder without one is left as written.</param>
    /// <param name="link">The link, for <c>{{link}}</c>; null in a message without one.</param>
    /// <param name="language">The email's language, for the HTML's <c>lang</c>.</param>
    public static RenderedEmail Render(
        string subject, string body, IReadOnlyDictionary<string, string> values, string? link, EmailLook look, string language)
    {
        ArgumentNullException.ThrowIfNull(subject);
        ArgumentNullException.ThrowIfNull(body);
        ArgumentNullException.ThrowIfNull(values);
        ArgumentNullException.ThrowIfNull(look);

        var renderedSubject = RemoveControlCharacters(Substitute(subject, values, link: null));
        var text = Substitute(Normalize(body), values, link);
        return new RenderedEmail(renderedSubject, Layout(renderedSubject, Paragraphs(Normalize(body), values, link, renderedSubject, look), look, language), text);
    }

    /// <summary>The names of the placeholders <paramref name="text"/> writes, each time it writes one.</summary>
    public static IEnumerable<string> PlaceholdersIn(string text) => Placeholder().Matches(text).Select(match => match.Groups[1].Value);

    private static string Substitute(string text, IReadOnlyDictionary<string, string> values, string? link) =>
        Placeholder().Replace(text, match => match.Groups[1].Value switch
        {
            EmailPlaceholders.Link when link is not null => link,
            var name when values.TryGetValue(name, out var value) => value,
            _ => match.Value,
        });

    private static string Paragraphs(string body, IReadOnlyDictionary<string, string> values, string? link, string subject, EmailLook look)
    {
        var html = new StringBuilder();
        foreach (var paragraph in BlankLines().Split(body))
        {
            var trimmed = paragraph.Trim('\n');
            if (trimmed.Trim().Length == 0)
                continue;

            html.Append("<p style=\"margin:0 0 16px\">");
            var position = 0;
            foreach (Match match in Placeholder().Matches(trimmed))
            {
                html.Append(Encode(trimmed[position..match.Index]));
                var name = match.Groups[1].Value;
                if (name == EmailPlaceholders.Link && link is not null)
                    html.Append(Button(link, subject, look));
                else
                    html.Append(Encode(values.TryGetValue(name, out var value) ? value : match.Value));
                position = match.Index + match.Length;
            }

            html.Append(Encode(trimmed[position..])).Append("</p>");
        }

        return html.ToString();
    }

    // The button carries the subject, and the address follows as text, for mail clients that hold links back.
    private static string Button(string link, string subject, EmailLook look) =>
        $"<a href=\"{Html.Encode(link)}\" style=\"display:inline-block;padding:10px 18px;border-radius:{look.Style.SmallCornerRadius}px;background:{look.Style.Colors.Accent};" +
        $"color:{look.Style.Colors.AccentText};text-decoration:none;font-weight:600\">{Html.Encode(subject)}</a>" +
        $"<br><span style=\"display:inline-block;margin-top:8px;font-size:13px;color:{look.Style.Colors.Muted};word-break:break-all\">{Html.Encode(link)}</span>";

    // Line breaks inside a paragraph stay.
    private static string Encode(string text) => Html.Encode(text).Replace("&#xA;", "<br>", StringComparison.Ordinal);

    private static string Layout(string subject, string paragraphs, EmailLook look, string language)
    {
        // The look's values were checked before they got here (ADR-0037): colors, whole numbers and quoted names, in style attributes.
        var (colors, font) = (look.Style.Colors, $"font-family:{look.Style.FontFamily ?? DefaultFonts}");
        var plate = colors.IsDark ? $";background:#ffffff;padding:4px 8px;border-radius:{look.Style.SmallCornerRadius}px" : string.Empty;
        var heading = look.LogoUrl is null
            ? $"<strong style=\"font-size:18px;color:{colors.Text}\">{Html.Encode(look.TenantName)}</strong>"
            : $"<img src=\"{Html.Encode(look.LogoUrl)}\" alt=\"{Html.Encode(look.TenantName)}\" height=\"48\" " +
              $"style=\"display:block;height:48px;max-width:240px;border:0{plate}\">";

        return $"<!DOCTYPE html><html lang=\"{Html.Encode(language)}\"><head><meta charset=\"utf-8\">" +
               $"<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{Html.Encode(subject)}</title></head>" +
               $"<body style=\"margin:0;padding:0;background:{colors.Background}\">" +
               $"<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"background:{colors.Background}\"><tr>" +
               "<td align=\"center\" style=\"padding:24px 12px\">" +
               "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" " +
               $"style=\"max-width:560px;background:{colors.Surface};border-radius:{look.Style.CornerRadius}px;border-top:4px solid {colors.Accent}\">" +
               $"<tr><td style=\"padding:24px 28px 8px;{font}\">{heading}</td></tr>" +
               $"<tr><td style=\"padding:8px 28px 12px;{font};font-size:15px;line-height:1.5;color:{colors.Text}\">{paragraphs}</td></tr>" +
               "</table></td></tr></table></body></html>";
    }

    private static string Normalize(string text) => text.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');

    private static string RemoveControlCharacters(string text) =>
        string.Concat(text.Where(character => !char.IsControl(character)));

    // A placeholder: {{name}}, with no brace inside. Saving a template refuses a name the message doesn't have.
    [GeneratedRegex(@"\{\{([^{}]*)\}\}")]
    private static partial Regex Placeholder();

    [GeneratedRegex(@"\n[ \t]*\n\s*")]
    private static partial Regex BlankLines();
}
