using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.EmailTemplates;

/// <summary>Every email in each of the tenant's languages, and whether the tenant wrote its own (ADR-0016).</summary>
public sealed class IndexModel(EmailTemplateService templates, ITenantContext tenantContext) : PageModel
{
    public IReadOnlyList<string> Languages { get; private set; } = [];

    /// <summary>The tenant's own templates, by message and language.</summary>
    public IReadOnlySet<(string Message, string Language)> Custom { get; private set; } = new HashSet<(string, string)>();

    /// <summary>The tenant's own templates in languages it doesn't enable: kept, unused.</summary>
    public IReadOnlyList<EmailTemplateSummary> Unused { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        Languages = tenantContext.Current!.Languages;
        var custom = await templates.ListAsync(cancellationToken);
        Custom = custom.Select(template => (template.Message, template.Language)).ToHashSet();
        Unused = [.. custom.Where(template => !Languages.Contains(template.Language, StringComparer.Ordinal))];
        return Page();
    }

    public static string Describe(string message) => EmailTemplateNames.Describe(message);
}
