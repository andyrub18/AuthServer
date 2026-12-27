using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Adding a passkey (ADR-0026), in two steps. The password first, with a code when the user has an authenticator app, so a stolen
/// session can't add one. Then a name, and the browser makes the passkey: the step's challenge, which only the first step gives, says
/// that the password was asked for this user in the last ten minutes.
/// </summary>
public sealed class PasskeyAddModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    PasskeyService passkeys,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "passkey_add";

    // Internal, so not a constructor parameter of this public class.
    private PasskeyCeremonies Ceremonies => HttpContext.RequestServices.GetRequiredService<PasskeyCeremonies>();

    // These bind from the posted form only, never from a query string, and never as a handler's parameters: Razor Pages logs those at Trace.
    [BindProperty, FromForm]
    public string? Password { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    [BindProperty, FromForm]
    public string? Name { get; set; }

    [BindProperty, FromForm]
    public string? PasskeyAnswer { get; set; }

    [BindProperty, FromForm]
    public string? PasskeyChallenge { get; set; }

    public string? Email { get; private set; }

    /// <summary>Whether the user has an authenticator app, so the page asks a code with the password (ADR-0021).</summary>
    public bool AsksCode { get; private set; }

    /// <summary>What the second step asks the browser; null in the first.</summary>
    internal PasskeyRequest? Asked { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken) =>
        await RefusalAsync(cancellationToken) is { Result: { } refusal } ? refusal : Page();

    /// <summary>The password, and a code when there's an authenticator.</summary>
    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        var (user, refusal) = await RefusalAsync(cancellationToken);
        if (refusal is not null)
            return refusal;

        if (string.IsNullOrEmpty(Password))
            return AskPassword(Resources.PageTexts.Common_PasswordMissing);

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user!, Password, Code, Action, target: null);
        if (check.SessionEnded)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!check.Succeeded)
            return AskPassword(check.Message);

        Asked = await Ceremonies.StartAddingAsync(user!);
        return Page();
    }

    /// <summary>
    /// The passkey the browser made. Refused, whatever the reason, the password is asked again: this step never gives a new challenge,
    /// or it would last forever.
    /// </summary>
    public async Task<IActionResult> OnPostPasskeyAsync(CancellationToken cancellationToken)
    {
        var (user, refusal) = await RefusalAsync(cancellationToken);
        if (refusal is not null)
            return refusal;

        if (PasskeyService.CleanName(Name) is not { } cleanName
            || await Ceremonies.CheckAddedAsync(user!, PasskeyAnswer, PasskeyChallenge) is not { } passkey)
            return AskPassword(Resources.PageTexts.PasskeyAdd_Refused);

        return await passkeys.AddAsync(user!, passkey, cleanName) switch
        {
            PasskeyAddition.Added => RedirectToPage("./Passkeys", new { done = PasskeysModel.Added }),
            // The user changed since this request read them: this session has ended.
            PasskeyAddition.Stale => Challenge(AuthServerDefaults.AuthenticationScheme),
            // The list shows both: the passkey is there already, or there's no room for it.
            _ => RedirectToPage("./Passkeys"),
        };
    }

    // The signed-in user, or where to send them instead: every step checks the same things.
    private async Task<(User? User, IActionResult? Result)> RefusalAsync(CancellationToken cancellationToken)
    {
        if (!Ceremonies.Available)
            return (null, NotFound());

        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return (null, Challenge(AuthServerDefaults.AuthenticationScheme));

        Email = user.Email;
        AsksCode = user.TwoFactorEnabled;
        return (user, await passkeys.CountAsync(user, cancellationToken) >= PasskeyService.MaxPerUser ? RedirectToPage("./Passkeys") : null);
    }

    private PageResult AskPassword(string error)
    {
        ModelState.Clear();
        ModelState.AddModelError(string.Empty, error);
        return Page();
    }
}
