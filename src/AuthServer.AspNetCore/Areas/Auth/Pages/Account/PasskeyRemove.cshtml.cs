using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Removing one of one's own passkeys (ADR-0026), once the password was asked again, with a code when the user has an authenticator
/// app. Every other session ends, since the lost device may have one, and this browser stays signed in. When the user needs a
/// second factor (<see cref="MfaRequirement"/>), the only one they have stays: the page says what to do first (ADR-0027).
/// </summary>
public sealed class PasskeyRemoveModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    PasskeyService passkeys,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "passkey_remove";

    // Both bind from the posted form only, never from a query string, and never as a handler's parameters: Razor Pages logs those at Trace.
    [BindProperty, FromForm]
    public string? Password { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    public string Name { get; private set; } = string.Empty;

    public string? Email { get; private set; }

    /// <summary>Whether the user has an authenticator app, so the page asks a code with the password (ADR-0021).</summary>
    public bool AsksCode { get; private set; }

    /// <summary>The passkey can't be removed yet: the user has no other second factor, and needs one.</summary>
    public bool IsOnlySecondFactor { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, CancellationToken cancellationToken) =>
        await LoadAsync(id, cancellationToken) is { Result: { } refusal } ? refusal : Page();

    /// <summary>The password, and a code when there's an authenticator.</summary>
    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        var (user, refusal) = await LoadAsync(id, cancellationToken);
        if (refusal is not null)
            return refusal;
        if (ServerSessions.SessionId(User) is not { } sessionId)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (IsOnlySecondFactor)
            return Page();

        if (string.IsNullOrEmpty(Password))
            return AskPassword(Resources.PageTexts.Common_PasswordMissing);

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user!, Password, Code, Action, target: null);
        if (check.SessionEnded)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!check.Succeeded)
            return AskPassword(check.Message);

        switch (await passkeys.RemoveAsync(user!, id, sessionId))
        {
            case PasskeyRemoval.Removed:
                break;
            case PasskeyRemoval.OnlySecondFactor:
                IsOnlySecondFactor = true;
                return Page();
            // Removed elsewhere, or the user changed, since the password was checked: this session has ended.
            default:
                return Challenge(AuthServerDefaults.AuthenticationScheme);
        }

        // The stamp changed: this browser's cookie is issued again with it, in the same session.
        await signInManager.RefreshSignInAsync(user!);
        return RedirectToPage("./Passkeys", new { done = PasskeysModel.Removed });
    }

    // The signed-in user, or where to send them instead. Another user's passkey isn't found, as one that doesn't exist.
    private async Task<(User? User, IActionResult? Result)> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        if (!PasskeysModel.AreAvailable(HttpContext))
            return (null, NotFound());

        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return (null, Challenge(AuthServerDefaults.AuthenticationScheme));
        if ((await passkeys.ListAsync(user, cancellationToken)).FirstOrDefault(passkey => passkey.Id == id) is not { } found)
            return (null, NotFound());

        Name = found.Name;
        Email = user.Email;
        AsksCode = user.TwoFactorEnabled;
        IsOnlySecondFactor = await passkeys.IsOnlySecondFactorAsync(user, cancellationToken);
        return (user, null);
    }

    private PageResult AskPassword(string error)
    {
        ModelState.Clear();
        ModelState.AddModelError(string.Empty, error);
        return Page();
    }
}
