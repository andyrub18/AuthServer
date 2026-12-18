using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Changing one's email address (ADR-0014): the current password first, with lockout counted, then a link to the new address. The
/// address changes only when that link is used, so a mistyped one locks nobody out. Whether another account has the new address
/// isn't said here: the link says so to whoever holds it.
/// </summary>
public sealed class ChangeEmailModel(
    AuthServerSignInManager signInManager,
    ActionTokenService actionTokens,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "change_email";

    // The password binds from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public InputModel Input { get; set; } = new();

    /// <summary>The address the link was sent to, once it's sent.</summary>
    public string? SentTo { get; private set; }

    public string? CurrentEmail { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        CurrentEmail = user.Email;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        CurrentEmail = user.Email;
        if (!ModelState.IsValid)
            return Page();

        var check = await CurrentPassword.CheckAsync(signInManager, audit, user, Input.CurrentPassword, Action, target: null);
        if (!check.Succeeded)
        {
            ModelState.AddModelError(string.Empty, check.IsLockedOut ? CurrentPassword.LockedOut : AccountService.WrongCurrentPassword);
            return Page();
        }

        if (!await actionTokens.MayRequestAsync(user, ActionPurpose.EmailChange, cancellationToken))
        {
            ModelState.AddModelError(string.Empty, "You asked to change your address a few minutes ago. Use the link we sent, or try again in a few minutes.");
            return Page();
        }

        var sent = await ActionEmail.SendEmailChangeAsync(user, Input.NewEmail, tenantContext.Current!, actionTokens, emailSender, Request, cancellationToken);
        if (sent.Code == ActionEmail.NotSent.Code)
        {
            // Logged by the user's id (ADR-0013); the link was deleted.
            ModelState.AddModelError(string.Empty, "The email couldn't be sent: try again later.");
            return Page();
        }

        if (!sent.Succeeded)
        {
            // A refused address: malformed, or the user's own.
            foreach (var error in sent.Errors)
                ModelState.AddModelError($"{nameof(Input)}.{nameof(InputModel.NewEmail)}", error);
            return Page();
        }

        SentTo = Input.NewEmail.Trim();
        return Page();
    }

    public sealed class InputModel
    {
        [Required]
        [EmailAddress]
        [StringLength(ActionTokenService.MaxEmailLength)]
        [Display(Name = "New email address")]
        public string NewEmail { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        [Display(Name = "Current password")]
        public string CurrentPassword { get; set; } = string.Empty;
    }
}
