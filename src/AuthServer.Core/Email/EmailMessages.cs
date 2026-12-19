namespace AuthServer.Core.Email;

/// <summary>
/// The emails AuthServer sends, by stable code (ADR-0016): the admin API names templates by them. Every email is one of these;
/// a new email adds one.
/// </summary>
public static class EmailMessages
{
    /// <summary>An administrator's invitation.</summary>
    public const string Invitation = "invitation";

    /// <summary>A link that confirms the address.</summary>
    public const string EmailVerification = "email_verification";

    /// <summary>An administrator's link to set a new password.</summary>
    public const string PasswordReset = "password_reset";

    /// <summary>"Forgot password", for a verified account.</summary>
    public const string PasswordResetRequested = "password_reset_requested";

    /// <summary>"Forgot password", for an account that was never set up or whose address isn't verified.</summary>
    public const string AccountSetupRequested = "account_setup_requested";

    /// <summary>The link sent to a new address (ADR-0014).</summary>
    public const string EmailChange = "email_change";

    /// <summary>The notice to an old address that it no longer signs in (ADR-0011, ADR-0014). It holds no link.</summary>
    public const string EmailChanged = "email_changed";

    public static IReadOnlyList<string> All { get; } =
        [Invitation, EmailVerification, PasswordReset, PasswordResetRequested, AccountSetupRequested, EmailChange, EmailChanged];

    public static bool Exists(string? message) => message is not null && All.Contains(message, StringComparer.Ordinal);

    /// <summary>Whether the message carries a link: every one but <see cref="EmailChanged"/>.</summary>
    public static bool HasLink(string message) => message != EmailChanged;

    /// <summary>
    /// Whether the message may greet its recipient by name (ADR-0017): only those that go to an address the user proved is
    /// theirs, since whoever chose the names may not own an unproven one. A new message offers none until shown otherwise.
    /// </summary>
    public static bool OffersNames(string message) => message is PasswordReset or PasswordResetRequested or EmailChanged;

    /// <summary>The placeholders a template of <paramref name="message"/> may use.</summary>
    public static IReadOnlyList<string> PlaceholdersOf(string message)
    {
        List<string> placeholders = [EmailPlaceholders.Tenant];
        if (OffersNames(message))
            placeholders.AddRange([EmailPlaceholders.FirstName, EmailPlaceholders.LastName]);
        placeholders.AddRange(HasLink(message) ? [EmailPlaceholders.Link, EmailPlaceholders.Expires] : [EmailPlaceholders.ChangedAt]);
        return placeholders;
    }
}

/// <summary>The names templates write between double braces: <c>{{tenant}}</c>.</summary>
public static class EmailPlaceholders
{
    /// <summary>The tenant's display name.</summary>
    public const string Tenant = "tenant";

    /// <summary>
    /// The recipient's first name, or nothing. Someone other than the address's owner may have chosen it, so only messages to a
    /// proven address have it (<see cref="EmailMessages.OffersNames"/>, ADR-0017).
    /// </summary>
    public const string FirstName = "first_name";

    /// <summary>The recipient's last name, or nothing; offered as <see cref="FirstName"/> is.</summary>
    public const string LastName = "last_name";

    /// <summary>The link: a button in the HTML body, its address in the text body.</summary>
    public const string Link = "link";

    /// <summary>How long the link works, in words.</summary>
    public const string Expires = "expires";

    /// <summary>When the address changed, as <c>yyyy-MM-dd HH:mm UTC</c>.</summary>
    public const string ChangedAt = "changed_at";

    /// <summary><c>{{name}}</c>.</summary>
    public static string Of(string name) => "{{" + name + "}}";
}
