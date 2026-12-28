namespace AuthServer.AspNetCore.Upstream;

/// <summary>
/// Why a browser came back from an identity provider without a session (ADR-0030): fixed codes for the sign-in page's URL, which maps
/// each to its own text. Never the provider's words. A person with no way in here gets one answer, whatever the reason.
/// </summary>
internal static class SignInProblem
{
    /// <summary>The answer was refused, or the person can't be signed in: the events say why.</summary>
    public const string Refused = "provider_refused";

    /// <summary>They gave up at the provider, or it said no to them.</summary>
    public const string Denied = "provider_denied";

    public const string Unreachable = "provider_unreachable";

    /// <summary>Nobody has their address here, and the connection doesn't create users.</summary>
    public const string NoAccount = "no_account";

    public const string TooManyAttempts = "too_many_attempts";

    // The account's address isn't confirmed: as after the right password (ADR-0014).
    public const string ConfirmationSent = "confirmation_sent";
    public const string ConfirmationInEmail = "confirmation_in_email";
    public const string ConfirmationNotSent = "confirmation_not_sent";

    /// <summary>Nor will they get a link: their directory changed the address, so an administrator sends it (ADR-0033).</summary>
    public const string AskAdministrator = "ask_administrator";

    /// <summary>The code's text in the page's language; null for anything else, which shows nothing.</summary>
    public static string? Describe(string? code) => code switch
    {
        Refused => Resources.PageTexts.Provider_Refused,
        Denied => Resources.PageTexts.Provider_Denied,
        Unreachable => Resources.PageTexts.Provider_Unreachable,
        NoAccount => Resources.PageTexts.Provider_NoAccount,
        TooManyAttempts => Resources.PageTexts.Common_TooManyAttempts,
        ConfirmationSent => Resources.PageTexts.Login_ConfirmNewLinkSent,
        ConfirmationInEmail => Resources.PageTexts.Login_ConfirmLinkInEmail,
        ConfirmationNotSent => Resources.PageTexts.Login_ConfirmLinkNotSent,
        AskAdministrator => Resources.PageTexts.Login_ConfirmAskAdministrator,
        _ => null,
    };
}
