using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Settings;

/// <summary>Removes the tenant's logo, after a confirmation (ADR-0016).</summary>
public sealed class RemoveLogoModel(TenantSettingsService settings) : PageModel
{
    public string LogoUrl { get; private set; } = string.Empty;

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        // Internal, so resolved here rather than in the public constructor.
        var look = HttpContext.RequestServices.GetRequiredService<TenantLook>();
        if (await look.LogoUrlAsync(Request, cancellationToken) is not { } logoUrl)
            return RedirectToPage("./Index");

        LogoUrl = logoUrl;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        await settings.RemoveLogoAsync(cancellationToken);
        return RedirectToPage("./Index", new { done = "logo_removed" });
    }
}
