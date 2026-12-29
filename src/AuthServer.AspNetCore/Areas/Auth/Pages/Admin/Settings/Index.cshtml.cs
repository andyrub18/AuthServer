using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Settings;

/// <summary>
/// The tenant's languages and branding, for its administrators (ADR-0016), whether its users need a second factor (ADR-0021), the
/// length of their new passwords (ADR-0024), and how long their sessions and tokens last (ADR-0029): the same service as the admin API's
/// <c>/tenant</c>. Its display name stays the operators' setting.
/// </summary>
public sealed class IndexModel(TenantSettingsService settings, IOptions<LifetimeSettings> serverLifetimes) : PageModel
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

    /// <summary>The server's lifetimes, which count where the tenant has none of its own.</summary>
    public LifetimeSettings Server => serverLifetimes.Value;

    public async Task<IActionResult> OnGetAsync(string? done, CancellationToken cancellationToken)
    {
        var current = await settings.GetAsync(cancellationToken);
        Input = InputModel.From(current, Server);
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
                Input.EmailSenderName ?? string.Empty, Input.Mfa, Input.PasswordMinLength, Input.ApplyTo),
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
            Input = InputModel.From(await settings.GetAsync(cancellationToken), Server);

        LogoUrl = await Look.LogoUrlAsync(Request, cancellationToken);
        return Page();
    }

    /// <summary>What counts without an accent color of the tenant's own (ADR-0037).</summary>
    public string ThemeAccentColor => Look.ThemeAccentColor;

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

        // The lifetimes (ADR-0029). Each is null when the form didn't send it: it stays as it is. Sent empty, it goes back to the server's.

        public LifetimeInput? SessionIdle { get; set; }

        public LifetimeInput? SessionMax { get; set; }

        public LifetimeInput? AccessToken { get; set; }

        public LifetimeInput? RefreshTokenIdle { get; set; }

        public LifetimeInput? RefreshTokenMax { get; set; }

        internal TenantLifetimes ApplyTo(TenantLifetimes own) => new()
        {
            SessionIdle = SessionIdle is { } sessionIdle ? sessionIdle.ToTimeSpan() : own.SessionIdle,
            SessionMax = SessionMax is { } sessionMax ? sessionMax.ToTimeSpan() : own.SessionMax,
            AccessToken = AccessToken is { } accessToken ? accessToken.ToTimeSpan() : own.AccessToken,
            RefreshTokenIdle = RefreshTokenIdle is { } refreshTokenIdle ? refreshTokenIdle.ToTimeSpan() : own.RefreshTokenIdle,
            RefreshTokenMax = RefreshTokenMax is { } refreshTokenMax ? refreshTokenMax.ToTimeSpan() : own.RefreshTokenMax,
        };

        // Every field, wherever the form is drawn from the stored settings: one left out would be saved as its default.
        internal static InputModel From(TenantSettings settings, LifetimeSettings server) => new()
        {
            Languages = [.. settings.Languages],
            DefaultLanguage = settings.DefaultLanguage,
            AccentColor = settings.AccentColor,
            EmailSenderName = settings.EmailSenderName,
            Mfa = settings.Mfa,
            PasswordMinLength = settings.PasswordMinLength,
            SessionIdle = LifetimeInput.From(settings.Lifetimes.SessionIdle, server.SessionIdle),
            SessionMax = LifetimeInput.From(settings.Lifetimes.SessionMax, server.SessionMax),
            AccessToken = LifetimeInput.From(settings.Lifetimes.AccessToken, server.AccessToken),
            RefreshTokenIdle = LifetimeInput.From(settings.Lifetimes.RefreshTokenIdle, server.RefreshTokenIdle),
            RefreshTokenMax = LifetimeInput.From(settings.Lifetimes.RefreshTokenMax, server.RefreshTokenMax),
        };
    }

    public enum LifetimeUnit
    {
        Minutes,
        Hours,
        Days,
    }

    /// <summary>A lifetime as the form has it: a number, or none for the server's setting, and its unit.</summary>
    public sealed class LifetimeInput
    {
        // More than any lifetime allowed, in any unit, and few enough for a TimeSpan: the service refuses the result.
        private const int MostCounted = 1_000_000;

        public int? Count { get; set; }

        public LifetimeUnit Unit { get; set; }

        internal TimeSpan? ToTimeSpan() => Count is not { } count ? null : Math.Clamp(count, 0, MostCounted) * LengthOf(Unit);

        // In the largest unit that writes it whole. An empty one has the unit of the server's, which the field shows: a number typed
        // over "14 days" is days.
        internal static LifetimeInput From(TimeSpan? own, TimeSpan server)
        {
            var value = own ?? server;
            var unit = value.Ticks % TimeSpan.TicksPerDay == 0 ? LifetimeUnit.Days
                : value.Ticks % TimeSpan.TicksPerHour == 0 ? LifetimeUnit.Hours
                : LifetimeUnit.Minutes;
            return new() { Count = own is null ? null : (int)(value / LengthOf(unit)), Unit = unit };
        }

        private static TimeSpan LengthOf(LifetimeUnit unit) => unit switch
        {
            LifetimeUnit.Days => TimeSpan.FromDays(1),
            LifetimeUnit.Hours => TimeSpan.FromHours(1),
            _ => TimeSpan.FromMinutes(1),
        };
    }

    /// <summary>The languages AuthServer ships, with their names.</summary>
    public static IEnumerable<(string Tag, string Name)> Shipped => Languages.Shipped.Select(tag => (tag, Languages.NativeName(tag)));
}
