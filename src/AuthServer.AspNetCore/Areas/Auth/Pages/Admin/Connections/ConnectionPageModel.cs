using AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>
/// What the pages that create, change and delete a connection share (ADR-0030): each asks for the administrator's own password
/// (ADR-0011), and a code when they have an authenticator app. A connection's provider can sign in as any user of its domains, so a
/// stolen session alone must not make one, or change one.
/// </summary>
public abstract class ConnectionPageModel : PageModel
{
    private readonly AuthServerSignInManager _signInManager;
    private readonly AuthenticatorService _authenticators;
    private readonly AuditService _audit;

    private protected ConnectionPageModel(AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit)
    {
        _signInManager = signInManager;
        _authenticators = authenticators;
        _audit = audit;
    }

    /// <summary>The signed-in administrator's own password. Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a password never works in a URL.
    public string? YourPassword { get; set; }

    /// <summary>A code from the signed-in administrator's authenticator app, or a recovery code, with their password (ADR-0021).</summary>
    [BindProperty, FromForm]
    public string? YourCode { get; set; }

    /// <summary>The signed-in administrator has an authenticator app: their password comes with a code.</summary>
    public bool AsksCode { get; private set; }

    private protected async Task LoadAsksCodeAsync() => AsksCode = await AdministratorPassword.AsksCodeAsync(_signInManager, User);

    // Null when the action may go on; otherwise the page, refusing it.
    private protected async Task<PageResult?> PasswordRefusalAsync(string action)
    {
        var refusal = string.IsNullOrEmpty(YourPassword)
            ? AdministratorPassword.MissingForConnection
            : await AdministratorPassword.RefusalAsync(_signInManager, _authenticators, _audit, User, YourPassword, YourCode, action, target: null);
        return refusal is null ? null : Refused([refusal]);
    }

    private protected PageResult Refused(IEnumerable<string> errors)
    {
        foreach (var error in errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }
}
