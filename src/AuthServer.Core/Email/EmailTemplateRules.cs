namespace AuthServer.Core.Email;

/// <summary>What a template must be before it's saved (ADR-0016), so a typo never reaches users.</summary>
public static class EmailTemplateRules
{
    public const int MaxSubjectLength = 200;
    public const int MaxBodyLength = 5000;

    /// <summary>The template's problems; none when it can be saved.</summary>
    public static List<string> Validate(string message, string? subject, string? body)
    {
        if (!EmailMessages.Exists(message))
            throw new ArgumentOutOfRangeException(nameof(message));

        var errors = new List<string>();
        var allowed = EmailMessages.PlaceholdersOf(message);
        var link = EmailPlaceholders.Of(EmailPlaceholders.Link);

        // PostgreSQL's text holds no NUL, and nobody writes one on purpose.
        if ((subject?.Contains('\0', StringComparison.Ordinal) ?? false) || (body?.Contains('\0', StringComparison.Ordinal) ?? false))
            errors.Add("A template can't hold a null character (U+0000).");

        if (string.IsNullOrWhiteSpace(subject))
            errors.Add("A subject is required.");
        else
        {
            if (subject.Length > MaxSubjectLength)
                errors.Add($"A subject has at most {MaxSubjectLength} characters.");
            if (subject.Contains('\n', StringComparison.Ordinal) || subject.Contains('\r', StringComparison.Ordinal))
                errors.Add("A subject is one line.");
            if (EmailRenderer.PlaceholdersIn(subject).Contains(EmailPlaceholders.Link, StringComparer.Ordinal))
                errors.Add($"A subject can't hold {link}: only the body does.");
            errors.AddRange(Unknown("subject", subject, allowed));
        }

        if (string.IsNullOrWhiteSpace(body))
            errors.Add("A body is required.");
        else
        {
            if (body.Length > MaxBodyLength)
                errors.Add($"A body has at most {MaxBodyLength} characters.");
            if (EmailMessages.HasLink(message)
                && EmailRenderer.PlaceholdersIn(body).Count(name => name == EmailPlaceholders.Link) != 1)
                errors.Add($"The body holds {link} exactly once: it becomes the button.");
            errors.AddRange(Unknown("body", body, allowed));
        }

        return errors;
    }

    private static IEnumerable<string> Unknown(string part, string text, IReadOnlyList<string> allowed) =>
        EmailRenderer.PlaceholdersIn(text)
            .Where(name => !allowed.Contains(name, StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .Select(name => $"The {part} holds {EmailPlaceholders.Of(name)}, which this email doesn't have. It may use "
                + string.Join(", ", allowed.Select(EmailPlaceholders.Of)) + ".");
}
