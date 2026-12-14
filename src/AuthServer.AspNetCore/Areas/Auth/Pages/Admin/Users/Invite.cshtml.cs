using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>Creates a user without a password and emails them an invitation to set one (ADR-0004).</summary>
public sealed class InviteModel(
    UserAdminService users, ActionTokenService actionTokens, IEmailSender emailSender, ITenantContext tenantContext) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public bool Invited { get; private set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return Page();

        var created = await users.CreateAsync(
            new NewUser(Input.Email, Input.FirstName, Input.LastName, IsAdministrator: Input.Administrator), cancellationToken);
        if (!created.Succeeded)
        {
            foreach (var error in created.Errors)
                ModelState.AddModelError(string.Empty, error);
            return Page();
        }

        await ActionEmail.SendAsync(
            created.Value!, tenantContext.Current!, ActionPurpose.Invitation, options: null, actionTokens, emailSender, Request, cancellationToken);
        Invited = true;
        return Page();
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
    }
}
