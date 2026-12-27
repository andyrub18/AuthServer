using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Sign-in's second step (ADR-0021): after the right password, a code from the user's authenticator app or a recovery code, or one of
/// their passkeys (ADR-0026). Only the step's own cookie reaches it, which opens nothing else. A wrong, reused or malformed code gets
/// one answer, and so does a passkey that can't be used.
/// </summary>
public sealed class LoginCodeModel(AuthServerSignInManager signInManager, PasskeyService passkeys) : PageModel
{
    // These bind from the posted form only, never from a query string, and never as a handler's parameters: Razor Pages logs those at Trace.
    [BindProperty, FromForm]
    public string? Code { get; set; }

    [BindProperty, FromForm]
    public string? PasskeyAnswer { get; set; }

    [BindProperty, FromForm]
    public string? PasskeyChallenge { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary>The step between the password and the code has expired, or no longer holds: sign in again.</summary>
    public bool Expired { get; private set; }

    /// <summary>The user has an authenticator app: the page asks for a code.</summary>
    public bool AsksCode { get; private set; }

    /// <summary>The user has a passkey, which does as well as a code. Only whoever typed the password learns it.</summary>
    public bool HasPasskey { get; private set; }

    private string? LocalReturnUrl => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;

    public async Task<IActionResult> OnGetAsync()
    {
        if (await signInManager.GetTwoFactorUserAsync() is not { } pending)
            return RedirectToPage("./Login", new { ReturnUrl = LocalReturnUrl });

        await LoadAsync(pending.User);
        return AsksCode || HasPasskey ? Page() : RedirectToPage("./LoginSetup", new { ReturnUrl = LocalReturnUrl });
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

        return await PageAgainAsync();
    }

    /// <summary>
    /// The user's passkey instead of a code. Every refusal gets one text, and the page comes back with a new challenge.
    /// </summary>
    public async Task<IActionResult> OnPostPasskeyAsync()
    {
        var signIn = await signInManager.SignInWithPasskeyAsync(PasskeyAnswer, PasskeyChallenge, isPersistent: false, secondStep: true);
        switch (signIn.Outcome)
        {
            case PasskeyOutcome.Succeeded:
                return LocalRedirect(LocalReturnUrl ?? Url.Page("/Index")!);
            case PasskeyOutcome.Expired:
                Expired = true;
                break;
            case PasskeyOutcome.RateLimited:
                ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_TooManyAttempts);
                break;
            default:
                ModelState.AddModelError(string.Empty, Resources.PageTexts.LoginCode_PasskeyRefused);
                break;
        }

        return await PageAgainAsync();
    }

    private async Task<PageResult> PageAgainAsync()
    {
        Code = null;
        if (await signInManager.GetTwoFactorUserAsync() is { } pending)
            await LoadAsync(pending.User);
        else
            Expired = true;
        return Page();
    }

    private async Task LoadAsync(User user)
    {
        AsksCode = user.TwoFactorEnabled;
        HasPasskey = await passkeys.CountAsync(user) > 0;
    }
}
