using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>
/// The current tenant's look on pages (ADR-0016): its accent color, the text on it, and its logo's address. The logo is looked up
/// once per request, and only when a page asks.
/// </summary>
internal sealed class TenantLook(ITenantContext tenantContext, ITenantLogoStore logos)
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

    /// <summary>The tenant's own accent color; null for AuthServer's, which the style sheet has.</summary>
    public string? AccentColor => tenantContext.Current?.AccentColor;

    /// <summary>The text color on <see cref="AccentColor"/>.</summary>
    public string? AccentText => AccentColor is { } color ? Branding.AccentTextFor(color) : null;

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
