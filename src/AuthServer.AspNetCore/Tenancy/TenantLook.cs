using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>
/// The current tenant's look on pages (ADR-0016, ADR-0037): its theme with its accent color, as a style, and its logo's address. The
/// style needs nothing stored but the tenant. The logo is looked up once per request, and only when a page asks.
/// </summary>
internal sealed class TenantLook(ITenantContext tenantContext, ITenantLogoStore logos, ThemeCatalog themes)
{
    /// <summary>The logo's path under the tenant's root.</summary>
    public const string LogoPath = "/Auth/Branding/Logo";

    /// <summary>
    /// The view data key of a page that reads nothing stored: the error page, whose error may be the database's. The layout then
    /// shows the tenant's name, not its logo, and no language picker, whose form needs an antiforgery token (and so the Data
    /// Protection key ring), and which would post outside the tenant from a page the exception handler re-executed.
    /// </summary>
    public const string NothingStored = "AuthServer.NothingStored";

    private TenantLogoInfo? _logo;
    private bool _looked;

    /// <summary>The page's <c>style</c> element; null when the style sheet says it all.</summary>
    public IHtmlContent? Style => LookStyle.Css(themes.LookOf(tenantContext.Current)) is { } css ? new HtmlString($"<style>{css}</style>") : null;

    /// <summary>The accent color that the tenant gets without one of its own: its theme's.</summary>
    public string ThemeAccentColor => themes.LookOf(tenantContext.Current is { } tenant ? tenant with { AccentColor = null } : null).Colors.Accent;

    /// <summary>The logo's address for this request's pages, with its version: a new logo gets past the caches.</summary>
    public async Task<string?> LogoUrlAsync(HttpRequest request, CancellationToken cancellationToken = default)
    {
        if (tenantContext.Current is null)
            return null;

        if (!_looked)
        {
            _logo = await logos.FindInfoAsync(cancellationToken);
            _looked = true;
        }

        return _logo is null ? null : $"{request.PathBase}{LogoPath}?v={_logo.Version}";
    }
}

/// <summary>
/// Absolute addresses for emails (ADR-0016): from <c>AuthServer:PublicOrigin</c> when it's set, else through the request being
/// served, as emailed links are. None outside a request without a public origin.
/// </summary>
internal sealed class HttpTenantPublicUrls(IHttpContextAccessor accessor, IOptions<AuthServerOptions> options) : ITenantPublicUrls
{
    public string? Logo(CurrentTenant tenant, TenantLogoInfo logo)
    {
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(logo);

        var publicOrigin = options.Value.PublicOrigin;
        string root;
        if (accessor.HttpContext?.Request is { } request)
            root = TenantPaths.PublicRoot(request, tenant.Slug, publicOrigin);
        else if (publicOrigin is not null)
            root = publicOrigin.AbsoluteUri.TrimEnd('/') + TenantPaths.Root(tenant.Slug);
        else
            return null;

        return $"{root}{TenantLook.LogoPath}?v={logo.Version}";
    }
}
