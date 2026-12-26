using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Localization;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Changing one's password (ADR-0014): the current one first, with lockout counted. Every other session then ends, with the user's
/// grants and tokens, and this browser stays signed in, in the same session.
/// </summary>
public sealed class ChangePasswordModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    AccountService accounts,
    AuditService audit,
    ITenantContext tenantContext) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "change_password";

    // Passwords bind from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public InputModel Input { get; set; } = new();

    /// <summary>The fewest characters of a new password in this tenant (ADR-0024), for the hint.</summary>
    public int RequiredLength => tenantContext.Current?.PasswordMinLength ?? PasswordRules.DefaultMinLength;

    /// <summary>Whether the user has an authenticator app, so the page asks a code with the password (ADR-0021).</summary>
    public bool AsksCode { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        AsksCode = user.TwoFactorEnabled;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null || ServerSessions.SessionId(User) is not { } sessionId)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        AsksCode = user.TwoFactorEnabled;
        if (!ModelState.IsValid)
            return Page();

        if (!string.Equals(Input.NewPassword, Input.ConfirmPassword, StringComparison.Ordinal))
        {
            ModelState.AddModelError($"{nameof(Input)}.{nameof(InputModel.ConfirmPassword)}", Resources.PageTexts.ChangePassword_Mismatch);
            return Page();
        }

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user, Input.CurrentPassword, Input.Code, Action, target: null);
        if (check.SessionEnded)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!check.Succeeded)
        {
            ModelState.AddModelError(string.Empty, check.Message);
            return Page();
        }

        // The password rules first, in the page's language: Core's messages are English. Core checks them again.
        var refused = await Texts.CheckPasswordAsync(signInManager.UserManager, user, Input.NewPassword, RequiredLength);
        if (refused.Count == 0 && !(await accounts.ChangePasswordAsync(user, Input.CurrentPassword, Input.NewPassword, sessionId)).Succeeded)
            refused = [Resources.PageTexts.Password_Rejected];
        if (refused.Count > 0)
        {
            foreach (var error in refused)
                ModelState.AddModelError($"{nameof(Input)}.{nameof(InputModel.NewPassword)}", error);
            return Page();
        }

        // The stamp changed: this browser's cookie is issued again with it, in the same session (ADR-0002's follow-up).
        await signInManager.RefreshSignInAsync(user);
        return RedirectToPage("/Index", new { done = IndexModel.PasswordChanged });
    }

    public sealed class InputModel
    {
        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [DataType(DataType.Password)]
        public string CurrentPassword { get; set; } = string.Empty;

        /// <summary>With an authenticator app: a code from it, or a recovery code (ADR-0021).</summary>
        public string? Code { get; set; }

        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [DataType(DataType.Password)]
        public string NewPassword { get; set; } = string.Empty;

        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [DataType(DataType.Password)]
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
