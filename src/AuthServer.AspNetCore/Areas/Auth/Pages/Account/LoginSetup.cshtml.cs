using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Setting up an authenticator app at sign-in (ADR-0021), for a user who needs one (<see cref="MfaRequirement"/>) and has none: after
/// the right password, under the step's own cookie. A code from the new key stores it and opens the session; the recovery codes are shown
/// once, then the user continues. A user who has a passkey never sets one up here: they use the passkey (ADR-0026), or someone who
/// only knows the password could set up their own app.
/// No cache keeps its answers: each may show a key or recovery codes.
/// </summary>
[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
public sealed class LoginSetupModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    PasskeyService passkeys,
    ITenantContext tenantContext) : PageModel
{
    // Both bind from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public string? SetupKey { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    internal AuthenticatorKeyView? Key { get; private set; }

    // Internal, so not a constructor parameter of this public class.
    private AuthenticatorSetupKeys SetupKeys => HttpContext.RequestServices.GetRequiredService<AuthenticatorSetupKeys>();

    /// <summary>The new recovery codes, once the key is set up: shown once.</summary>
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }

    public bool Expired { get; private set; }

    /// <summary>The account was locked since the password: no setup, and no session, until it ends.</summary>
    public bool LockedOut { get; private set; }

    public string ContinueUrl => (Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null) ?? Url.Page("/Index")!;

    private string? LocalReturnUrl => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null;

    public async Task<IActionResult> OnGetAsync()
    {
        if (await signInManager.GetTwoFactorUserAsync() is not { } pending || !MfaRequirement.AppliesTo(tenantContext.Current, pending.User))
            return RedirectToPage("./Login", new { ReturnUrl = LocalReturnUrl });
        if (await HasSecondFactorAsync(pending.User))
            return RedirectToPage("./LoginCode", new { ReturnUrl = LocalReturnUrl });

        ShowNewKey(pending.User);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (await signInManager.GetTwoFactorUserAsync() is not { } pending)
        {
            Expired = true;
            return Page();
        }

        var user = pending.User;
        if (await HasSecondFactorAsync(user))
            return RedirectToPage("./LoginCode", new { ReturnUrl = LocalReturnUrl });

        if (SetupKeys.Unprotect(user, SetupKey) is not { } key)
        {
            // The page sat for too long: a new key, to scan again.
            ModelState.AddModelError(string.Empty, Resources.PageTexts.Setup_KeyExpired);
            ShowNewKey(user);
            return Page();
        }

        var (outcome, codes) = await signInManager.SetUpAndSignInAsync(key, Code);
        switch (outcome)
        {
            case SecondStep.Succeeded:
                RecoveryCodes = codes;
                return Page();
            case SecondStep.AlreadySetUp:
                return RedirectToPage("./LoginCode", new { ReturnUrl = LocalReturnUrl });
            case SecondStep.Expired:
                Expired = true;
                return Page();
            case SecondStep.LockedOut:
                LockedOut = true;
                return Page();
            default:
                ModelState.AddModelError(string.Empty,
                    outcome == SecondStep.RateLimited ? Resources.PageTexts.Common_TooManyAttempts : Resources.PageTexts.Setup_WrongNewCode);
                Key = AuthenticatorKeyView.For(tenantContext.Current!.DisplayName, user.Email ?? string.Empty, key);
                Code = null;
                return Page();
        }
    }

    private async Task<bool> HasSecondFactorAsync(User user) => user.TwoFactorEnabled || await passkeys.CountAsync(user) > 0;

    private void ShowNewKey(User user)
    {
        var key = authenticators.NewKey();
        SetupKey = SetupKeys.Protect(user, key);
        Key = AuthenticatorKeyView.For(tenantContext.Current!.DisplayName, user.Email ?? string.Empty, key);
        Code = null;
    }
}
