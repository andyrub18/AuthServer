using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Net.Http.Headers;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Branding;

/// <summary>
/// The tenant's logo, to anyone (ADR-0016): sign-in pages and emails show it. Served with its stored type, never sniffed, under a
/// policy that lets it run nothing. The tenant comes from the URL, so another tenant's logo is never reached.
/// </summary>
public sealed class LogoModel(ITenantLogoStore logos) : PageModel
{
    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        var logo = await logos.FindAsync(cancellationToken);
        if (logo is null)
            return NotFound();

        Response.Headers.XContentTypeOptions = "nosniff";
        Response.Headers.ContentSecurityPolicy = "default-src 'none'";
        Response.Headers.CacheControl = "public, max-age=3600";

        // The file result answers 304 to a matching If-None-Match.
        return new FileContentResult(logo.Content, logo.ContentType)
        {
            EntityTag = new EntityTagHeaderValue($"\"{logo.ContentHash}\""),
            LastModified = logo.UpdatedAt,
        };
    }
}
