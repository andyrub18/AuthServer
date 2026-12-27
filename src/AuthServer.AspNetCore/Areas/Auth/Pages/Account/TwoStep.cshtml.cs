using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// The account's two-step sign-in (ADR-0021): whether it's on, how many recovery codes are left, new codes, and removing the
/// authenticator app unless the user needs one (<see cref="MfaRequirement"/>). Both changes ask for the password and a code again
/// (<see cref="CurrentPassword"/>). Setting up and replacing are on <see cref="TwoStepSetupModel"/>.
/// No cache keeps its answers: one may show new recovery codes.
/// </summary>
[ResponseCache(Duration = 0, Location = ResponseCacheLocation.None, NoStore = true)]
public sealed class TwoStepModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    ITenantContext tenantContext,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event, for new recovery codes.</summary>
    internal const string NewCodesAction = "recovery_codes";

    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event, for removing the authenticator.</summary>
    internal const string RemoveAction = "mfa_remove";

    /// <summary>The <c>done</c> codes.</summary>
    public const string Removed = "removed";

    public const string SetUp = "set_up";

    [BindProperty(SupportsGet = true)]
    public string? Done { get; set; }

    public string? DoneMessage => Done switch
    {
        Removed => Resources.PageTexts.TwoStep_Removed,
        SetUp => Resources.PageTexts.TwoStep_SetUpDone,
        _ => null,
    };

    // Both bind from the posted form only, never from a query string.
    [BindProperty, FromForm]
    public string? Password { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    public bool Enabled { get; private set; }

    public int RemainingCodes { get; private set; }

    /// <summary>The user needs a second factor: the page offers to replace the app, not to remove it.</summary>
    public bool Required { get; private set; }

    /// <summary>New recovery codes: shown once, in this answer only.</summary>
    public IReadOnlyList<string>? RecoveryCodes { get; private set; }

    public string? Email { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        await LoadAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostCodesAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!user.TwoFactorEnabled)
            return RedirectToPage();

        if (await RefusalAsync(user, NewCodesAction) is { } refusal)
            return refusal;

        // None when the user changed since the password was checked: this session has ended.
        RecoveryCodes = await authenticators.NewRecoveryCodesAsync(user);
        if (RecoveryCodes is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        await LoadAsync(user);
        return Page();
    }

    public async Task<IActionResult> OnPostRemoveAsync()
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null || ServerSessions.SessionId(User) is not { } sessionId)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!user.TwoFactorEnabled)
            return RedirectToPage();

        // Before the password: nothing to type, and no recovery code spent, for what won't be done.
        if (MfaRequirement.AppliesTo(tenantContext.Current, user))
            return await StaysAsync(user);

        if (await RefusalAsync(user, RemoveAction) is { } refusal)
            return refusal;

        switch (await authenticators.RemoveAsync(user, sessionId))
        {
            case AuthenticatorRemoval.Removed:
                break;
            // Required since the check above.
            case AuthenticatorRemoval.Required:
                return await StaysAsync(user);
            // Removed elsewhere, or the user changed, since the password was checked: this session has ended.
            default:
                return Challenge(AuthServerDefaults.AuthenticationScheme);
        }

        // The stamp changed: this browser's cookie is issued again with it, in the same session.
        await signInManager.RefreshSignInAsync(user);
        return RedirectToPage(new { done = Removed });
    }

    private async Task<PageResult> StaysAsync(User user)
    {
        ModelState.AddModelError(string.Empty, Resources.PageTexts.TwoStep_Required);
        await LoadAsync(user);
        return Page();
    }

    // The page with what was wrong, or the sign-in page when the session ended meanwhile; null when the password and code are right.
    private async Task<IActionResult?> RefusalAsync(User user, string action)
    {
        var message = Resources.PageTexts.Common_PasswordMissing;
        if (!string.IsNullOrEmpty(Password))
        {
            var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user, Password, Code, action, target: null);
            if (check.Succeeded)
                return null;
            if (check.SessionEnded)
                return Challenge(AuthServerDefaults.AuthenticationScheme);
            message = check.Message;
        }

        ModelState.AddModelError(string.Empty, message);
        await LoadAsync(user);
        return Page();
    }

    private async Task LoadAsync(User user)
    {
        Email = user.Email;
        Enabled = user.TwoFactorEnabled;
        Required = MfaRequirement.AppliesTo(tenantContext.Current, user);
        RemainingCodes = Enabled ? await authenticators.RemainingRecoveryCodesAsync(user) : 0;
        Password = null;
        Code = null;
    }
}
