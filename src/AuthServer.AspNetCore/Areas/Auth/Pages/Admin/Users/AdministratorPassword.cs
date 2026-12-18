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
    /// Checks the signed-in administrator's password (<see cref="CurrentPassword.CheckAsync"/>), with the other administrator as
    /// the refusal's <c>target</c> when there's one.
    /// </summary>
    public static async Task<bool> ConfirmAsync(
        AuthServerSignInManager signInManager, AuditService audit, ClaimsPrincipal principal, string password, string action, Guid? target) =>
        await signInManager.UserManager.GetUserAsync(principal) is { } administrator
        && (await CurrentPassword.CheckAsync(signInManager, audit, administrator, password, action, target)).Succeeded;
}
