using AuthServer.AspNetCore.Localization;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// The language picker every user page shows (ADR-0016): a POST, with antiforgery, that keeps the language in a cookie under the
/// tenant's path and returns to the page, by a local URL only. A signed-in user's language is saved too, for their emails.
/// </summary>
public sealed class LanguageModel(ITenantContext tenantContext, UserManager<User> userManager, AccountService accounts) : PageModel
{
    [BindProperty, FromForm]
    public string? Language { get; set; }

    [BindProperty, FromForm]
    public string? ReturnUrl { get; set; }

    public IActionResult OnGet() => NotFound();

    public async Task<IActionResult> OnPostAsync()
    {
        var back = Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Account/Login")!;

        // The page may be an emailed link's, whose URL holds its token: as on that page, nothing keeps or passes it on.
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";

        // Only a language the tenant enables, by its exact tag: anything else changes nothing.
        var tenant = tenantContext.Current!;
        if (Language is null || !tenant.Languages.Contains(Language, StringComparer.Ordinal))
            return LocalRedirect(back);

        Response.Cookies.Append(PageLanguage.CookieName, Language, new CookieOptions
        {
            Path = $"{Request.PathBase}/",
            Secure = true,
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            MaxAge = PageLanguage.CookieLifetime,
            // The person asked for it.
            IsEssential = true,
        });

        // Through the session's own scheme: this page lets anyone in, so the request has authenticated nobody.
        var session = await HttpContext.AuthenticateAsync(AuthServerDefaults.AuthenticationScheme);
        // A failure (another change to the user at the same moment) leaves their saved language as it was: the cookie still
        // holds the choice for pages, and the user can pick again.
        if (session.Succeeded && await userManager.GetUserAsync(session.Principal) is { } user)
            _ = await accounts.SetLanguageAsync(user, Language);

        return LocalRedirect(back);
    }
}
