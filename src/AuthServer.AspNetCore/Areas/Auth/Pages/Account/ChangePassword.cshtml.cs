using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Changing one's password (ADR-0014): the current one first, with lockout counted. Every other session then ends, with the user's
/// grants and tokens, and this browser stays signed in, in the same session.
/// </summary>
public sealed class ChangePasswordModel(AuthServerSignInManager signInManager, AccountService accounts, AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "change_password";

    // Passwords bind from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public InputModel Input { get; set; } = new();

    public async Task<IActionResult> OnGetAsync() =>
        await signInManager.UserManager.GetUserAsync(User) is null ? Challenge(AuthServerDefaults.AuthenticationScheme) : Page();

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null || ServerSessions.SessionId(User) is not { } sessionId)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        if (!ModelState.IsValid)
            return Page();

        if (!string.Equals(Input.NewPassword, Input.ConfirmPassword, StringComparison.Ordinal))
        {
            ModelState.AddModelError($"{nameof(Input)}.{nameof(InputModel.ConfirmPassword)}", "The new passwords don't match.");
            return Page();
        }

        var check = await CurrentPassword.CheckAsync(signInManager, audit, user, Input.CurrentPassword, Action, target: null);
        if (!check.Succeeded)
        {
            ModelState.AddModelError(string.Empty, check.IsLockedOut ? CurrentPassword.LockedOut : AccountService.WrongCurrentPassword);
            return Page();
        }

        var changed = await accounts.ChangePasswordAsync(user, Input.CurrentPassword, Input.NewPassword, sessionId);
        if (!changed.Succeeded)
        {
            foreach (var error in changed.Errors)
                ModelState.AddModelError($"{nameof(Input)}.{nameof(InputModel.NewPassword)}", error);
            return Page();
        }

        // The stamp changed: this browser's cookie is issued again with it, in the same session (ADR-0002's follow-up).
        await signInManager.RefreshSignInAsync(user);
        return RedirectToPage("/Index", new { done = IndexModel.PasswordChanged });
    }

    public sealed class InputModel
    {
        [Required]
        [DataType(DataType.Password)]
        [Display(Name = "Current password")]
        public string CurrentPassword { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [Display(Name = "New password")]
        public string NewPassword { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [Display(Name = "The new password again")]
        public string ConfirmPassword { get; set; } = string.Empty;
    }
}
