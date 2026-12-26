using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Setting up an authenticator app from the account, or replacing it (ADR-0021). The page shows a new key; its form confirms a code
/// from it, with the password, and a code from the current authenticator when there's one. The new code is checked first, so a
/// recovery code isn't spent on a mistyped one. Once set up, the other sessions end, this one stays, and the recovery codes are
/// shown once. The old key and codes keep working until then.
/// No cache keeps its answers: each may show a key or recovery codes.
/// </summary>
[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
public sealed class TwoStepSetupModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    ITenantContext tenantContext,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "mfa_setup";

    // All bind from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public string? SetupKey { get; set; }

    [BindProperty, FromForm]
    public string? Password { get; set; }

    [BindProperty, FromForm]
    public string? CurrentCode { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    internal AuthenticatorKeyView? Key { get; private set; }

    // Internal, so not a constructor parameter of this public class.
    private AuthenticatorSetupKeys SetupKeys => HttpContext.RequestServices.GetRequiredService<AuthenticatorSetupKeys>();

    /// <summary>The user has an authenticator app already: this replaces it, and asks a code from it.</summary>
    public bool Replacing { get; private set; }

    /// <summary>The new recovery codes, once the key is set up: shown once.</summary>
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }

    public string? Email { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        Load(user);
        ShowNewKey(user);
        return Page();
    }

    public async Task<IActionResult> OnPostAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null || ServerSessions.SessionId(User) is not { } sessionId)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        Load(user);
        if (SetupKeys.Unprotect(user, SetupKey) is not { } key)
        {
            // The page sat for too long: a new key, to scan again.
            ModelState.AddModelError(string.Empty, Resources.PageTexts.Setup_KeyExpired);
            ShowNewKey(user);
            return Page();
        }

        var refusal = !await AuthenticatorService.IsRightForNewKeyAsync(user, key, Code) ? Resources.PageTexts.Setup_WrongNewCode
            : string.IsNullOrEmpty(Password) ? Resources.PageTexts.Common_PasswordMissing
            : null;
        if (refusal is null)
        {
            var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user, Password, CurrentCode, Action, target: null);
            if (check.SessionEnded)
                return Challenge(AuthServerDefaults.AuthenticationScheme);
            if (!check.Succeeded)
                refusal = check.Message;
        }

        if (refusal is null)
        {
            var setup = await authenticators.EnableAsync(user, key, Code, sessionId);
            if (setup.Succeeded)
            {
                // The stamp changed: this browser's cookie is issued again with it, in the same session.
                await signInManager.RefreshSignInAsync(user);
                RecoveryCodes = setup.RecoveryCodes;
                return Page();
            }

            // The user changed since the password was checked: this session has ended.
            if (setup.Outcome == SetupOutcome.Stale)
                return Challenge(AuthServerDefaults.AuthenticationScheme);

            refusal = setup.Outcome == SetupOutcome.LockedOut ? Resources.PageTexts.Common_LockedOut : Resources.PageTexts.Setup_WrongNewCode;
        }

        ModelState.AddModelError(string.Empty, refusal);
        ShowKey(user, key);
        return Page();
    }

    private void Load(User user)
    {
        Email = user.Email;
        Replacing = user.TwoFactorEnabled;
    }

    private void ShowNewKey(User user)
    {
        var key = authenticators.NewKey();
        SetupKey = SetupKeys.Protect(user, key);
        ShowKey(user, key);
    }

    private void ShowKey(User user, string key)
    {
        Key = AuthenticatorKeyView.For(tenantContext.Current!.DisplayName, user.Email ?? string.Empty, key);
        Password = null;
        CurrentCode = null;
        Code = null;
    }
}
