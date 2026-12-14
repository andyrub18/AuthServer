using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Extensions;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>Where a tenant lives in the server's URLs: <c>/t/{slug}</c>, under the host app's own path base (ADR-0001).</summary>
internal static class TenantPaths
{
    internal static readonly PathString Prefix = new("/t");

    private static readonly object AppPathBaseKey = new();

    /// <summary>"/t/{slug}": the tenant's root, under which its endpoints, pages and cookies live.</summary>
    internal static PathString Root(string slug) => Prefix.Add(new PathString("/" + slug));

    /// <summary>Remembers the path base the request had before the tenant's root was added to it.</summary>
    internal static void SetAppPathBase(HttpContext context, PathString pathBase) => context.Items[AppPathBaseKey] = pathBase;

    /// <summary>
    /// The tenant's root for links that leave the request, such as emailed ones: from <paramref name="publicOrigin"/> when it's set,
    /// else as <see cref="Issuer"/>.
    /// </summary>
    internal static string PublicRoot(HttpRequest request, string slug, Uri? publicOrigin) =>
        publicOrigin is null ? Issuer(request, slug) : publicOrigin.AbsoluteUri.TrimEnd('/') + Root(slug);

    /// <summary>
    /// The issuer of the tenant <paramref name="slug"/>, reached through this request's scheme and host: <c>https://host/t/acme</c>.
    /// No trailing slash: OpenIddict builds the issuer the same way, from the scheme, host and path base.
    /// </summary>
    internal static string Issuer(HttpRequest request, string slug)
    {
        var appPathBase = request.HttpContext.Items.TryGetValue(AppPathBaseKey, out var value) && value is PathString pathBase
            ? pathBase
            : request.PathBase;
        return UriHelper.BuildAbsolute(request.Scheme, request.Host, appPathBase.Add(Root(slug)));
    }
}
