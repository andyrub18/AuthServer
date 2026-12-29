using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Tenants;

public sealed class EditModel(TenantService tenants, ThemeCatalog themes) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string Slug { get; private set; } = string.Empty;

    public bool IsSystem { get; private set; }

    /// <summary>The server's themes, by name (ADR-0037).</summary>
    public IReadOnlyList<string> Themes => themes.Names;

    /// <summary>The tenant's theme when the server no longer defines it.</summary>
    public string? MissingTheme { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await tenants.FindAsync(id, cancellationToken) is not { } tenant)
            return NotFound();

        Show(tenant);
        Input = new InputModel { DisplayName = tenant.DisplayName, SignUp = tenant.SignUp, Status = tenant.Status, Theme = tenant.Theme };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await tenants.FindAsync(id, cancellationToken) is not { } tenant)
            return NotFound();

        Show(tenant);
        var result = await tenants.UpdateAsync(id, new TenantUpdate(Input.DisplayName, Input.SignUp, Input.Status, Input.Theme), cancellationToken);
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
        MissingTheme = tenant.Theme is { } theme && !themes.Has(theme) ? theme : null;
    }

    public sealed class InputModel
    {
        public string DisplayName { get; set; } = string.Empty;

        public SignUpMode SignUp { get; set; }

        public TenantStatus Status { get; set; }

        public string? Theme { get; set; }
    }
}
