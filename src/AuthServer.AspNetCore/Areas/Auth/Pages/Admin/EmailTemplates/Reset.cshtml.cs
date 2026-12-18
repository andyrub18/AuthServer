using AuthServer.Core.Email;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.EmailTemplates;

/// <summary>Deletes the tenant's own template for one email in one language, after a confirmation (ADR-0016).</summary>
public sealed class ResetModel(EmailTemplateService templates) : PageModel
{
    public string Message { get; private set; } = string.Empty;

    public string Language { get; private set; } = string.Empty;

    public string Subject { get; private set; } = string.Empty;

    public string Description => EmailTemplateNames.Describe(Message);

    public async Task<IActionResult> OnGetAsync(string message, string language, CancellationToken cancellationToken)
    {
        if (await templates.GetAsync(message, language, cancellationToken) is not { } template)
            return NotFound();

        // Nothing to delete: back to the template.
        if (!template.Custom)
            return RedirectToPage("./Edit", new { message, language });

        Message = template.Message;
        Language = template.Language;
        Subject = template.Subject;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string message, string language, CancellationToken cancellationToken)
    {
        var result = await templates.ResetAsync(message, language, cancellationToken);
        return result.Succeeded ? RedirectToPage("./Edit", new { message, language, done = "reset" }) : NotFound();
    }
}
