using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Changing one's email address (ADR-0014): the current password first, with lockout counted, then a link to the new address. The
/// address changes only when that link is used, so a mistyped one locks nobody out. Whether another account has the new address
/// isn't said here: the link says so to whoever holds it. A user whose identity provider is their only way in can't change it
/// themselves (ADR-0031): another address would take them out of that rule.
/// </summary>
public sealed class ChangeEmailModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    ActionTokenService actionTokens,
    ConnectionService connections,
    EmailComposer emailComposer,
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

    /// <summary>The page says that an administrator changes the address, instead of showing its form.</summary>
    public bool Managed { get; private set; }

    /// <summary>Whether the user has an authenticator app, so the page asks a code with the password (ADR-0021).</summary>
    public bool AsksCode { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        CurrentEmail = user.Email;
        AsksCode = user.TwoFactorEnabled;
        Managed = await connections.IsOnlyWayInAsync(user, cancellationToken);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        CurrentEmail = user.Email;
        AsksCode = user.TwoFactorEnabled;
        // Before the password: nothing to check for a change that isn't theirs to make.
        Managed = await connections.IsOnlyWayInAsync(user, cancellationToken);
        if (Managed || !ModelState.IsValid)
            return Page();

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user, Input.CurrentPassword, Input.Code, Action, target: null);
        if (check.SessionEnded)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!check.Succeeded)
        {
            ModelState.AddModelError(string.Empty, check.Message);
            return Page();
        }

        if (!await actionTokens.MayRequestAsync(user, ActionPurpose.EmailChange, cancellationToken))
        {
            ModelState.AddModelError(string.Empty, Resources.PageTexts.ChangeEmail_TooSoon);
            return Page();
        }

        var sent = await ActionEmail.SendEmailChangeAsync(user, Input.NewEmail, tenantContext.Current!, actionTokens, emailComposer, emailSender, Request, cancellationToken);
        if (sent.Code == ActionEmail.NotSent.Code)
        {
            // Logged by the user's id (ADR-0013); the link was deleted.
            ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_EmailNotSent);
            return Page();
        }

        // The rule was turned on since this request began.
        if (sent.Code == ActionTokenService.EmailManaged.Code)
        {
            Managed = true;
            return Page();
        }

        if (!sent.Succeeded)
        {
            // A refused address: the user's own, or malformed.
            ModelState.AddModelError($"{nameof(Input)}.{nameof(InputModel.NewEmail)}",
                sent.Code == ActionTokenService.SameEmail.Code ? Resources.PageTexts.ChangeEmail_Same : Resources.PageTexts.ChangeEmail_Invalid);
            return Page();
        }

        SentTo = Input.NewEmail.Trim();
        return Page();
    }

    public sealed class InputModel
    {
        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [EmailAddress(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Email))]
        [StringLength(ActionTokenService.MaxEmailLength, ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_TooLong))]
        public string NewEmail { get; set; } = string.Empty;

        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [DataType(DataType.Password)]
        public string CurrentPassword { get; set; } = string.Empty;

        /// <summary>With an authenticator app: a code from it, or a recovery code (ADR-0021).</summary>
        public string? Code { get; set; }
    }
}
