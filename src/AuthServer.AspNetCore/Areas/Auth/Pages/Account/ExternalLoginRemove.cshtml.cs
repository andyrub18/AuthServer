using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// An administrator removes one of their own links to an identity provider (ADR-0030), once the password was asked again, with a code
/// when they have an authenticator app. Every other session ends, since one may have been opened through it, and this browser stays
/// signed in.
/// </summary>
public sealed class ExternalLoginRemoveModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    ExternalLoginService externalLogins,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "external_login_remove";

    // Both bind from the posted form only, never from a query string, and never as a handler's parameters: Razor Pages logs those at Trace.
    [BindProperty, FromForm]
    public string? Password { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    /// <summary>The connection's name.</summary>
    public string Name { get; private set; } = string.Empty;

    public string? Email { get; private set; }

    /// <summary>Whether the user has an authenticator app, so the page asks a code with the password (ADR-0021).</summary>
    public bool AsksCode { get; private set; }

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

        if (string.IsNullOrEmpty(Password))
            return AskPassword(Resources.PageTexts.Common_PasswordMissing);

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user!, Password, Code, Action, target: null);
        if (check.SessionEnded)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!check.Succeeded)
            return AskPassword(check.Message);

        // Removed elsewhere, or the user changed, since the password was checked: this session has ended.
        if (!await externalLogins.RemoveOwnAsync(user!, id, sessionId))
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        // The stamp changed: this browser's cookie is issued again with it, in the same session.
        await signInManager.RefreshSignInAsync(user!);
        return RedirectToPage("./ExternalLogins", new { done = ExternalLoginsModel.Removed });
    }

    // The administrator, or where to send them instead. Another user's link isn't found, as one that doesn't exist.
    private async Task<(User? User, IActionResult? Result)> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return (null, Challenge(AuthServerDefaults.AuthenticationScheme));
        if (!user.IsAdministrator
            || (await externalLogins.ListAsync(user, cancellationToken)).FirstOrDefault(login => login.Id == id) is not { } found)
            return (null, NotFound());

        Name = found.ConnectionName;
        Email = user.Email;
        AsksCode = user.TwoFactorEnabled;
        return (user, null);
    }

    private PageResult AskPassword(string error)
    {
        ModelState.Clear();
        ModelState.AddModelError(string.Empty, error);
        return Page();
    }
}
