using AuthServer.Core.Email;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.EmailTemplates;

/// <summary>What each email is, for the console (English, as the console is).</summary>
internal static class EmailTemplateNames
{
    public static string Describe(string message) => message switch
    {
        EmailMessages.Invitation => "An administrator's invitation",
        EmailMessages.Registration => "The link a sign-up sends, to confirm the address and choose a password",
        EmailMessages.EmailVerification => "A link that confirms the address only",
        EmailMessages.PasswordReset => "An administrator's link to set a new password",
        EmailMessages.PasswordResetRequested => "Forgot password, for a verified account",
        EmailMessages.AccountSetupRequested => "Forgot password, for an account never set up or not verified",
        EmailMessages.EmailChange => "The link sent to a new address",
        EmailMessages.EmailChanged => "The notice to an old address that it changed",
        EmailMessages.PasskeyAdded => "The notice to a user that a passkey was added to their account",
        EmailMessages.ExternalLoginAdded => "The notice to a user that their account can be signed in to with an identity provider",
        _ => message,
    };
}
