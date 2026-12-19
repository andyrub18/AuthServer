using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.EmailTemplates;

/// <summary>
/// One email in one language (ADR-0016): the tenant's own subject and body, checked as the admin API checks them, with a preview
/// rendered from sample values. Going back to AuthServer's template is the Reset page's, after a confirmation.
/// </summary>
public sealed class EditModel(
    EmailTemplateService templates, EmailComposer composer, ITenantContext tenantContext, IOptions<AuthServerOptions> options) : PageModel
{
    private static readonly Dictionary<string, string> Notices = new(StringComparer.Ordinal)
    {
        ["saved"] = "The template is saved: emails use it from now on.",
        ["reset"] = "The template is AuthServer's again.",
    };

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string Message { get; private set; } = string.Empty;

    public string Language { get; private set; } = string.Empty;

    public bool Custom { get; private set; }

    public string? Notice { get; private set; }

    /// <summary>The preview, once asked for.</summary>
    public RenderedEmail? Preview { get; private set; }

    public IReadOnlyList<string> Placeholders => EmailMessages.PlaceholdersOf(Message);

    public string Description => EmailTemplateNames.Describe(Message);

    public async Task<IActionResult> OnGetAsync(string message, string language, string? done, CancellationToken cancellationToken)
    {
        if (await templates.GetAsync(message, language, cancellationToken) is not { } template)
            return NotFound();

        Show(template);
        Input = new InputModel { Subject = template.Subject, Body = template.Body };
        Notice = done is not null ? Notices.GetValueOrDefault(done) : null;

        // A stored template the rules no longer accept, such as one with names where ADR-0017 or ADR-0018 took them away, says why:
        // it still sends, with those placeholders empty, but can't be saved as it is.
        if (template.Custom)
        {
            foreach (var error in EmailTemplateRules.Validate(template.Message, template.Subject, template.Body))
                ModelState.AddModelError(string.Empty, error);
        }

        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string message, string language, CancellationToken cancellationToken)
    {
        if (await templates.GetAsync(message, language, cancellationToken) is not { } template)
            return NotFound();

        var result = await templates.SaveAsync(message, language, Input.Subject, Input.Body, cancellationToken);
        if (result.Succeeded)
            return RedirectToPage(new { message, language, done = "saved" });

        Show(template);
        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    public async Task<IActionResult> OnPostPreviewAsync(string message, string language, CancellationToken cancellationToken)
    {
        if (await templates.GetAsync(message, language, cancellationToken) is not { } template)
            return NotFound();

        Show(template);
        var errors = EmailTemplateRules.Validate(message, Input.Subject?.Trim(), Input.Body);
        foreach (var error in errors)
            ModelState.AddModelError(string.Empty, error);

        var link = TenantPaths.PublicRoot(Request, tenantContext.Current!.Slug, options.Value.PublicOrigin) + ActionEmail.ActionPath + "?token=example";
        Preview = await composer.PreviewAsync(message, language, Input.Subject ?? string.Empty, Input.Body ?? string.Empty, link, cancellationToken);
        return Page();
    }

    private void Show(EmailTemplateView template)
    {
        Message = template.Message;
        Language = template.Language;
        Custom = template.Custom;
    }

    public sealed class InputModel
    {
        public string? Subject { get; set; }

        public string? Body { get; set; }
    }
}
