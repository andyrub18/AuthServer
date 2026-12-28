using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// ADR-0011 and ADR-0012: the console asks an administrator for their own password again for each action that can take over or lock
/// out another administrator (changing their address, sending them a link, disabling or erasing them, removing their authenticator
/// app or a link to an identity provider, or whether a second factor is required of them, ADR-0028), or make a new one (inviting an
/// administrator). So does each change to the tenant's identity providers, which can sign in as its users (ADR-0030). A stolen session
/// alone can't do it. An administrator with an authenticator app types a code from it too, or a recovery code (ADR-0021).
/// </summary>
internal static class AdministratorPassword
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string EmailChange = "email_change";
    internal const string Link = "link";
    internal const string Disable = "disable";
    internal const string Erase = "erase";
    internal const string InviteAdministrator = "invite_administrator";
    internal const string RemoveMfa = "remove_mfa";
    internal const string MfaRequirement = "mfa_requirement";
    internal const string RemoveExternalLogin = "remove_external_login";
    internal const string ConnectionCreate = "connection_create";
    internal const string ConnectionUpdate = "connection_update";
    internal const string ConnectionDelete = "connection_delete";

    /// <summary>One answer for every refusal: a wrong password, a locked account.</summary>
    internal const string Refusal = "That isn't your password, or your account is locked for now. Nothing was changed.";

    /// <summary>One answer for every refusal of an administrator with an authenticator app: a wrong password or code, a locked account.</summary>
    internal const string RefusalWithCode = "That isn't your password or code, or your account is locked for now. Nothing was changed.";

    /// <summary>Too many passwords are being checked for this IP address (ADR-0023): this one wasn't looked at.</summary>
    internal const string RateLimited = "Too many attempts. Nothing was changed. Try again in a few minutes.";

    /// <summary>100 wrong passwords in a row (ADR-0024). Told plainly: it takes this administrator's session to read it.</summary>
    internal const string PasswordBlocked =
        "Your password is blocked after too many wrong attempts. Nothing was changed. Set a new one with \"Forgot your password?\" on the sign-in page.";

    internal const string Missing = "Type your password: this action on another administrator asks for it.";

    internal const string MissingCode = "Type a code from your authenticator app, or a recovery code, with your password: this action asks for it.";

    internal const string MissingToInvite = "Type your password: inviting an administrator asks for it.";

    internal const string MissingForConnection = "Type your password: changing how people sign in asks for it.";

    /// <summary>Whether an action on <paramref name="user"/> asks for the password: they administer the tenant, and aren't oneself.</summary>
    public static bool IsAsked(User user, bool isSelf) => user.IsAdministrator && !isSelf;

    /// <summary>Whether the signed-in administrator types a code with their password: they have an authenticator app.</summary>
    public static async Task<bool> AsksCodeAsync(AuthServerSignInManager signInManager, ClaimsPrincipal principal) =>
        (await signInManager.UserManager.GetUserAsync(principal))?.TwoFactorEnabled == true;

    /// <summary>
    /// Checks the signed-in administrator's password, and code if they have an authenticator app (<see cref="CurrentPassword.CheckAsync"/>),
    /// with the other administrator as the refusal's <c>target</c> when there's one. Null when confirmed; otherwise the refusal.
    /// </summary>
    public static async Task<string?> RefusalAsync(
        AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit, ClaimsPrincipal principal,
        string password, string? code, string action, Guid? target)
    {
        if (await signInManager.UserManager.GetUserAsync(principal) is not { } administrator)
            return Refusal;

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, administrator, password, code, action, target);
        return check.Outcome switch
        {
            ReauthenticationOutcome.Accepted => null,
            ReauthenticationOutcome.MissingCode => MissingCode,
            ReauthenticationOutcome.RateLimited => RateLimited,
            ReauthenticationOutcome.PasswordBlocked => PasswordBlocked,
            _ => administrator.TwoFactorEnabled ? RefusalWithCode : Refusal,
        };
    }
}
