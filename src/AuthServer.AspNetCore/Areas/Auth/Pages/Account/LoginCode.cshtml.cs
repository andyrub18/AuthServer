using AuthServer.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Sign-in's second step (ADR-0021): after the right password, a code from the user's authenticator app or a recovery code. Only
/// the step's own cookie reaches it, which opens nothing else. A wrong, reused or malformed code gets one answer.
/// </summary>
public sealed class LoginCodeModel(AuthServerSignInManager signInManager) : PageModel
{
    // The code binds from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public string? Code { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary>The step between the password and the code has expired, or no longer holds: sign in again.</summary>
    public bool Expired { get; private set; }

    private string? LocalReturnUrl => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;

    public async Task<IActionResult> OnGetAsync()
    {
        if (await signInManager.GetTwoFactorUserAsync() is not { } pending)
            return RedirectToPage("./Login", new { ReturnUrl = LocalReturnUrl });

        return pending.User.TwoFactorEnabled ? Page() : RedirectToPage("./LoginSetup", new { ReturnUrl = LocalReturnUrl });
    }

    public async Task<IActionResult> OnPostAsync()
    {
        switch (await signInManager.SignInWithCodeAsync(Code))
        {
            case SecondStep.Succeeded:
                return LocalRedirect(LocalReturnUrl ?? Url.Page("/Index")!);
            case SecondStep.NeedsSetup:
                return RedirectToPage("./LoginSetup", new { ReturnUrl = LocalReturnUrl });
            case SecondStep.Expired:
                Expired = true;
                break;
            case SecondStep.Blocked:
                ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_CodesBlocked);
                break;
            case SecondStep.LockedOut:
                ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_LockedOut);
                break;
            case SecondStep.RateLimited:
                ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_TooManyAttempts);
                break;
            default:
                ModelState.AddModelError(string.Empty, Resources.PageTexts.LoginCode_Wrong);
                break;
        }

        Code = null;
        return Page();
    }
}
