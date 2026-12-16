using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// ADR-0011 and ADR-0012: the console asks an administrator for their own password again for each action that can take over or lock
/// out another administrator (changing their address, sending them a link, disabling or erasing them), or make a new one (inviting
/// an administrator). A stolen session alone can't do it.
/// </summary>
internal static class AdministratorPassword
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string EmailChange = "email_change";
    internal const string Link = "link";
    internal const string Disable = "disable";
    internal const string Erase = "erase";
    internal const string InviteAdministrator = "invite_administrator";

    /// <summary>One answer for every refusal: a wrong password, a locked account.</summary>
    internal const string Refusal = "That isn't your password, or your account is locked for now. Nothing was changed.";

    internal const string Missing = "Type your password: this action on another administrator asks for it.";

    internal const string MissingToInvite = "Type your password: inviting an administrator asks for it.";

    /// <summary>Whether an action on <paramref name="user"/> asks for the password: they administer the tenant, and aren't oneself.</summary>
    public static bool IsAsked(User user, bool isSelf) => user.IsAdministrator && !isSelf;

    /// <summary>
    /// Checks the signed-in administrator's password with Identity, which opens no session, refuses a disabled or locked account,
    /// and counts a wrong password toward lockout. A refusal records <c>user.reauthentication_failed</c>, and <c>user.locked_out</c>
    /// when it locks the account, with the other administrator as <c>target</c> when there's one. The password is never kept.
    /// </summary>
    public static async Task<bool> ConfirmAsync(
        AuthServerSignInManager signInManager, AuditService audit, ClaimsPrincipal principal, string password, string action, Guid? target)
    {
        var administrator = await signInManager.UserManager.GetUserAsync(principal);
        if (administrator is null)
            return false;

        var wasLockedOut = await signInManager.UserManager.IsLockedOutAsync(administrator);
        var result = await signInManager.CheckPasswordSignInAsync(administrator, password, lockoutOnFailure: true);
        if (result.Succeeded)
            return true;

        // Sign-in failures' reasons (ADR-0006), which also make the event's outcome a failure.
        var reason = result switch
        {
            { IsNotAllowed: true } => administrator.DisabledAt is null ? AuditReasons.EmailUnconfirmed : AuditReasons.Disabled,
            { IsLockedOut: true } when wasLockedOut => AuditReasons.LockedOut,
            _ => AuditReasons.WrongPassword,
        };
        var subject = AuditSubject.User(administrator.Id);
        var data = new Dictionary<string, string> { ["action"] = action };
        if (target is { } id)
            data["target"] = id.ToString();
        await audit.RecordAsync(new AuditRecord(AuditActions.UserReauthenticationFailed, subject, reason, Data: data));
        if (result.IsLockedOut && !wasLockedOut)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserLockedOut, subject));
        return false;
    }
}
