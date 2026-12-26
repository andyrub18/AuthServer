using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Settings;

/// <summary>
/// The tenant's languages and branding, for its administrators (ADR-0016), whether its users need a second factor (ADR-0021), and the
/// length of their new passwords (ADR-0024): the same service as the admin API's <c>/tenant</c>. Its display name stays the operators'
/// setting.
/// </summary>
public sealed class IndexModel(TenantSettingsService settings) : PageModel
{
    private static readonly Dictionary<string, string> Notices = new(StringComparer.Ordinal)
    {
        ["saved"] = "The settings are saved.",
        ["logo_saved"] = "The logo is saved.",
        ["logo_removed"] = "The logo is removed.",
    };

    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string? Notice { get; private set; }

    /// <summary>The logo's address, when there is one.</summary>
    public string? LogoUrl { get; private set; }

    public async Task<IActionResult> OnGetAsync(string? done, CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken);
        Input = InputModel.From(current);
        Notice = done is not null ? Notices.GetValueOrDefault(done) : null;
        LogoUrl = await Look.LogoUrlAsync(Request, cancellationToken);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        // Such as a length that isn't a number: it binds to nothing, which would save the rest and change nothing there.
        if (!ModelState.IsValid)
            return await RefusedAsync([], cancellationToken);

        var result = await settings.UpdateAsync(
            new TenantSettingsChange(Input.Languages, Input.DefaultLanguage ?? string.Empty, Input.AccentColor ?? string.Empty,
                Input.EmailSenderName ?? string.Empty, Input.Mfa, Input.PasswordMinLength),
            cancellationToken);
        if (result.Succeeded)
            return RedirectToPage(new { done = "saved" });

        return await RefusedAsync(result.Errors, cancellationToken);
    }

    public async Task<IActionResult> OnPostLogoAsync(IFormFile? logo, CancellationToken cancellationToken)
    {
        if (logo is null)
            return await RefusedAsync(["Choose an image file."], cancellationToken, keepInput: false);

        // Up to one byte past the limit: the service refuses anything larger.
        await using var stream = logo.OpenReadStream();
        var content = new byte[Math.Min(logo.Length, Core.Tenancy.Branding.MaxLogoBytes + 1)];
        await stream.ReadAtLeastAsync(content, content.Length, throwOnEndOfStream: false, cancellationToken);

        var result = await settings.SetLogoAsync(logo.ContentType, content, cancellationToken);
        return result.Succeeded
            ? RedirectToPage(new { done = "logo_saved" })
            : await RefusedAsync(result.Errors, cancellationToken, keepInput: false);
    }

    private async Task<IActionResult> RefusedAsync(IEnumerable<string> errors, CancellationToken cancellationToken, bool keepInput = true)
    {
        foreach (var error in errors)
            ModelState.AddModelError(string.Empty, error);

        if (!keepInput)
            Input = InputModel.From(await settings.GetAsync(cancellationToken));

        LogoUrl = await Look.LogoUrlAsync(Request, cancellationToken);
        return Page();
    }

    // Internal, so resolved here rather than in the public constructor.
    private TenantLook Look => HttpContext.RequestServices.GetRequiredService<TenantLook>();

    public sealed class InputModel
    {
        public List<string> Languages { get; set; } = [];

        public string? DefaultLanguage { get; set; }

        public string? AccentColor { get; set; }

        public string? EmailSenderName { get; set; }

        /// <summary>Null when the form didn't send it: it stays as it is.</summary>
        public MfaPolicy? Mfa { get; set; }

        /// <summary>The fewest characters of a new password (ADR-0024). Null when the form didn't send it: it stays as it is.</summary>
        public int? PasswordMinLength { get; set; }

        // Every field, wherever the form is drawn from the stored settings: one left out would be saved as its default.
        internal static InputModel From(TenantSettings settings) => new()
        {
            Languages = [.. settings.Languages],
            DefaultLanguage = settings.DefaultLanguage,
            AccentColor = settings.AccentColor,
            EmailSenderName = settings.EmailSenderName,
            Mfa = settings.Mfa,
            PasswordMinLength = settings.PasswordMinLength,
        };
    }

    /// <summary>The languages AuthServer ships, with their names.</summary>
    public static IEnumerable<(string Tag, string Name)> Shipped => Languages.Shipped.Select(tag => (tag, Languages.NativeName(tag)));
}
