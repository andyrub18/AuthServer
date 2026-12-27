using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// Creates a user without a password and emails them an invitation to set one (ADR-0004). Inviting an administrator asks for one's own
/// password (ADR-0012).
/// </summary>
public sealed class InviteModel(
    UserAdminService users, ActionTokenService actionTokens, EmailComposer emailComposer, IEmailSender emailSender, ITenantContext tenantContext,
    AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    /// <summary>The signed-in administrator's own password, to invite an administrator (ADR-0012). Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a password never works in a URL.
    public string? YourPassword { get; set; }

    /// <summary>A code from the signed-in administrator's authenticator app, or a recovery code, with their password (ADR-0021).</summary>
    [BindProperty, FromForm]
    public string? YourCode { get; set; }

    /// <summary>The signed-in administrator has an authenticator app: their password comes with a code.</summary>
    public bool AsksCode { get; private set; }

    public bool Invited { get; private set; }

    /// <summary>The user created whose invitation couldn't be sent (ADR-0013): their page sends it again.</summary>
    public Guid? NotSentTo { get; private set; }

    public async Task OnGetAsync() => AsksCode = await AdministratorPassword.AsksCodeAsync(signInManager, User);

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        AsksCode = await AdministratorPassword.AsksCodeAsync(signInManager, User);
        if (!ModelState.IsValid)
            return Page();

        // ADR-0012: the administrator invited could act on every other one, so a stolen session alone mustn't make one.
        if (Input.Administrator && await PasswordRefusalAsync() is { } refusal)
        {
            ModelState.AddModelError(string.Empty, refusal);
            return Page();
        }

        var created = await users.CreateAsync(
            new NewUser(Input.Email, Input.FirstName, Input.LastName, IsAdministrator: Input.Administrator, MfaRequired: Input.MfaRequired),
            cancellationToken);
        if (!created.Succeeded)
        {
            foreach (var error in created.Errors)
                ModelState.AddModelError(string.Empty, error);
            return Page();
        }

        var sent = await ActionEmail.SendAsync(
            created.Value!, tenantContext.Current!, ActionPurpose.Invitation, options: null, actionTokens, emailComposer, emailSender, Request, cancellationToken);
        if (!sent.Succeeded)
        {
            // Logged by the user's id (ADR-0013). The user stays: inviting again would find the address taken.
            NotSentTo = created.Value!.Id;
            return Page();
        }

        Invited = true;
        return Page();
    }

    // Null when the invitation may go on; otherwise the refusal's message.
    private async Task<string?> PasswordRefusalAsync()
    {
        if (string.IsNullOrEmpty(YourPassword))
            return AdministratorPassword.MissingToInvite;

        return await AdministratorPassword.RefusalAsync(
            signInManager, authenticators, audit, User, YourPassword, YourCode, AdministratorPassword.InviteAdministrator, target: null);
    }

    public sealed class InputModel
    {
        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "First name")]
        public string? FirstName { get; set; }

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "Last name")]
        public string? LastName { get; set; }

        /// <summary>Administers this tenant in this console.</summary>
        public bool Administrator { get; set; }

        /// <summary>The user needs a second factor, whatever the tenant requires (ADR-0028).</summary>
        public bool MfaRequired { get; set; }
    }
}
