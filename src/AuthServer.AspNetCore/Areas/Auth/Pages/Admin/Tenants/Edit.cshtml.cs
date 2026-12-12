using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Tenants;

public sealed class EditModel(TenantService tenants) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string Slug { get; private set; } = string.Empty;

    public bool IsSystem { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await tenants.FindAsync(id, cancellationToken) is not { } tenant)
            return NotFound();

        Show(tenant);
        Input = new InputModel { DisplayName = tenant.DisplayName, SignUp = tenant.SignUp, Status = tenant.Status };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await tenants.FindAsync(id, cancellationToken) is not { } tenant)
            return NotFound();

        Show(tenant);
        var result = await tenants.UpdateAsync(id, new TenantUpdate(Input.DisplayName, Input.SignUp, Input.Status), cancellationToken);
        if (result.Succeeded)
            return RedirectToPage("./Index");

        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    private void Show(Tenant tenant)
    {
        Slug = tenant.Slug;
        IsSystem = tenant.IsSystem;
    }

    public sealed class InputModel
    {
        public string DisplayName { get; set; } = string.Empty;

        public SignUpMode SignUp { get; set; }

        public TenantStatus Status { get; set; }
    }
}
