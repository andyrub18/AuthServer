using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Tenants;

public sealed class CreateModel(TenantService tenants) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        var result = await tenants.CreateAsync(new TenantInput(Input.Slug, Input.DisplayName, Input.SignUp), cancellationToken);
        if (result.Succeeded)
            return RedirectToPage("./Index");

        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    public sealed class InputModel
    {
        public string Slug { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;

        public SignUpMode SignUp { get; set; } = SignUpMode.Closed;
    }
}
