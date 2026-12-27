using AuthServer.AspNetCore.Localization;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// The language picker of the pages anyone may open (ADR-0016): a POST, with antiforgery, that keeps the language and returns to the
/// page, by a local URL only. The pages that need a session post to the account page's handler instead (the layout says why).
/// </summary>
public sealed class LanguageModel : PageModel
{
    [BindProperty, FromForm]
    public string? Language { get; set; }

    [BindProperty, FromForm]
    public string? ReturnUrl { get; set; }

    public IActionResult OnGet() => NotFound();

    public async Task<IActionResult> OnPostAsync()
    {
        await PageLanguage.PickAsync(HttpContext, Language);
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Account/Login")!);
    }
}
