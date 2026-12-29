using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Tenants;

/// <summary>
/// Creates a tenant with its first administrator, invited by email: without one, nobody could manage the new tenant's users or clients.
/// The admin API's <c>POST /tenants</c> does the same, through the same service (ADR-0007).
/// </summary>
public sealed class CreateModel(ThemeCatalog themes) : PageModel
{
    /// <summary>The server's themes, by name (ADR-0037).</summary>
    public IReadOnlyList<string> Themes => themes.Names;

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return Page();

        // Resolved here: the service is internal, and a page model's constructor is public.
        var provisioning = HttpContext.RequestServices.GetRequiredService<TenantProvisioning>();
        var result = await provisioning.CreateAsync(
            new TenantInput(Input.Slug, Input.DisplayName, Input.SignUp, Input.Theme),
            new TenantAdministrator(Input.AdministratorEmail, Input.AdministratorFirstName, Input.AdministratorLastName),
            Request,
            cancellationToken);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error);
            return Page();
        }

        return RedirectToPage("./Index");
    }
    public sealed class InputModel
    {
        public string Slug { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;

        public SignUpMode SignUp { get; set; } = SignUpMode.Closed;

        public string? Theme { get; set; }

        [Required]
        [EmailAddress]
        [Display(Name = "Administrator's email")]
        public string AdministratorEmail { get; set; } = string.Empty;

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "First name")]
        public string? AdministratorFirstName { get; set; }

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "Last name")]
        public string? AdministratorLastName { get; set; }
    }
}
