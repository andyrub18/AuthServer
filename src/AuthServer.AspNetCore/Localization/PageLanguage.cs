using System.Globalization;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Filters;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Net.Http.Headers;
using static OpenIddict.Abstractions.OpenIddictConstants;
using SameSiteMode = Microsoft.AspNetCore.Http.SameSiteMode;

namespace AuthServer.AspNetCore.Localization;

/// <summary>
/// The language of AuthServer's user pages (ADR-0016): the first of these that the tenant enables. The language picked on a page
/// (its cookie), the <c>ui_locales</c> of the authorization request the page serves, the signed-in user's language, the browser's
/// <c>Accept-Language</c>, and the tenant's default. The console stays English.
/// </summary>
internal static class PageLanguage
{
    /// <summary>The picked language's cookie: the tag alone, under the tenant's path.</summary>
    public const string CookieName = "AuthServer.Language";

    public static readonly TimeSpan CookieLifetime = TimeSpan.FromDays(365);

    private static readonly object ItemKey = new();

    /// <summary>The language of the page being served, once the filter chose it; English otherwise.</summary>
    public static string Of(HttpContext context) =>
        context.Items.TryGetValue(ItemKey, out var language) && language is string value ? value : Languages.English;

    /// <summary>Whether the page offers the language picker: a user page, in a tenant that enables more than one language.</summary>
    public static bool OffersPicker(HttpContext context) =>
        context.Items.ContainsKey(ItemKey) && context.RequestServices.GetRequiredService<ITenantContext>().Current?.Languages.Count > 1;

    /// <summary>
    /// Keeps the language picked on a page: in a cookie under the tenant's path, and as the signed-in user's own, for their emails.
    /// Only a language the tenant enables, by its exact tag: anything else changes nothing. The caller answers with a redirect to
    /// the page, by a local URL only.
    /// </summary>
    public static async Task PickAsync(HttpContext context, string? language)
    {
        // The page may be an emailed link's, whose URL holds its token: as on that page, nothing keeps or passes it on.
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers["Referrer-Policy"] = "no-referrer";

        var tenant = context.RequestServices.GetRequiredService<ITenantContext>().Current!;
        if (language is null || !tenant.Languages.Contains(language, StringComparer.Ordinal))
            return;

        context.Response.Cookies.Append(CookieName, language, new CookieOptions
        {
            Path = $"{context.Request.PathBase}/",
            Secure = true,
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            MaxAge = CookieLifetime,
            // The person asked for it.
            IsEssential = true,
        });

        // A failure (another change to the user at the same moment) leaves their saved language as it was: the cookie still
        // holds the choice for pages, and the user can pick again.
        if (await SignedInUserAsync(context) is { } user)
            _ = await context.RequestServices.GetRequiredService<AccountService>().SetLanguageAsync(user, language);
    }

    /// <param name="fromRequestOnly">Whether to skip the signed-in user's language, which the database holds.</param>
    public static async Task<string> ChooseAsync(HttpContext context, CurrentTenant tenant, bool fromRequestOnly = false)
    {
        if (tenant.Languages.Count == 1)
            return tenant.Languages[0];

        return Match(context.Request.Cookies[CookieName], tenant)
            ?? FromUiLocales(await ReturnUrlAsync(context.Request), context.Request.PathBase, tenant)
            ?? (fromRequestOnly ? null : Match((await SignedInUserAsync(context))?.Language, tenant))
            ?? FromAcceptLanguage(context.Request, tenant)
            ?? tenant.DefaultLanguage;
    }

    /// <summary>
    /// The first of <c>ui_locales</c>, in the client's order, that the tenant enables, when <paramref name="returnUrl"/> is a local
    /// URL of this tenant's authorization endpoint.
    /// </summary>
    internal static string? FromUiLocales(string? returnUrl, PathString tenantRoot, CurrentTenant tenant)
    {
        if (string.IsNullOrEmpty(returnUrl) || returnUrl[0] != '/' || (returnUrl.Length > 1 && returnUrl[1] is '/' or '\\'))
            return null;

        var query = returnUrl.IndexOf('?', StringComparison.Ordinal);
        if (query < 0 || returnUrl[..query] != tenantRoot.Add("/connect/authorize").Value)
            return null;

        var parameters = QueryHelpers.ParseQuery(returnUrl[query..]);
        if (!parameters.TryGetValue(Parameters.UiLocales, out var uiLocales))
            return null;

        return uiLocales.ToString().Split(' ', StringSplitOptions.RemoveEmptyEntries)
            .Select(tag => Match(tag, tenant))
            .FirstOrDefault(language => language is not null);
    }

    internal static string? FromAcceptLanguage(HttpRequest request, CurrentTenant tenant)
    {
        IList<StringWithQualityHeaderValue> accepted;
        try
        {
            accepted = request.GetTypedHeaders().AcceptLanguage;
        }
        catch (FormatException)
        {
            return null;
        }

        return accepted
            .Where(value => value.Quality is not 0)
            .OrderByDescending(value => value.Quality ?? 1)
            .Select(value => Match(value.Value.Value, tenant))
            .FirstOrDefault(language => language is not null);
    }

    private static string? Match(string? tag, CurrentTenant tenant) => Languages.Match(tag, tenant.Languages);

    // The page's ReturnUrl, from the query or, on a POST, from the form: the authorization request it serves.
    private static async Task<string?> ReturnUrlAsync(HttpRequest request)
    {
        if (request.Query.TryGetValue("ReturnUrl", out var fromQuery))
            return fromQuery.ToString();
        if (!HttpMethods.IsPost(request.Method) || !request.HasFormContentType)
            return null;

        var form = await request.ReadFormAsync(request.HttpContext.RequestAborted);
        return form.TryGetValue("ReturnUrl", out var fromForm) ? fromForm.ToString() : null;
    }

    // Through the session's own scheme, since a page anyone may open has authenticated nobody: never the host app's sign-in.
    private static async Task<User?> SignedInUserAsync(HttpContext context)
    {
        var session = await context.AuthenticateAsync(AuthServerDefaults.AuthenticationScheme);
        if (!session.Succeeded)
            return null;

        var users = context.RequestServices.GetRequiredService<UserManager<User>>();
        return await users.GetUserAsync(session.Principal);
    }

    /// <summary>
    /// Sets the culture of an AuthServer page's request, before model binding, so its texts and validation messages are in the
    /// page's language. Only the Auth area's pages have it (ADR-0016): never the host app's requests. The error page's chooses
    /// <paramref name="fromRequestOnly"/>, since its error may be the database's.
    /// </summary>
    internal sealed class Filter(bool fromRequestOnly = false) : IAsyncResourceFilter
    {
        public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
        {
            var http = context.HttpContext;
            var language = http.RequestServices.GetRequiredService<ITenantContext>().Current is { } tenant
                ? await ChooseAsync(http, tenant, fromRequestOnly)
                : Languages.English;

            http.Items[ItemKey] = language;
            var culture = Languages.Culture(language);
            var (previousCulture, previousUiCulture) = (CultureInfo.CurrentCulture, CultureInfo.CurrentUICulture);
            CultureInfo.CurrentCulture = culture;
            CultureInfo.CurrentUICulture = culture;
            try
            {
                await next();
            }
            finally
            {
                CultureInfo.CurrentCulture = previousCulture;
                CultureInfo.CurrentUICulture = previousUiCulture;
            }
        }
    }

    /// <summary>The console's pages: English, until the console is translated (ADR-0016's follow-ups).</summary>
    internal sealed class EnglishFilter : IAsyncResourceFilter
    {
        public async Task OnResourceExecutionAsync(ResourceExecutingContext context, ResourceExecutionDelegate next)
        {
            var (previousCulture, previousUiCulture) = (CultureInfo.CurrentCulture, CultureInfo.CurrentUICulture);
            var english = Languages.Culture(Languages.English);
            CultureInfo.CurrentCulture = english;
            CultureInfo.CurrentUICulture = english;
            try
            {
                await next();
            }
            finally
            {
                CultureInfo.CurrentCulture = previousCulture;
                CultureInfo.CurrentUICulture = previousUiCulture;
            }
        }
    }
}
