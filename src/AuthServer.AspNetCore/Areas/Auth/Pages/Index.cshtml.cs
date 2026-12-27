using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Localization;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages;

public sealed class IndexModel(UserManager<User> userManager, AuthServerSignInManager signInManager, SessionService sessions) : PageModel
{
    /// <summary>The <c>done</c> code after a password change (ADR-0014).</summary>
    public const string PasswordChanged = "password_changed";

    /// <summary>What was just done, as a fixed code: only known codes show a message.</summary>
    [BindProperty(SupportsGet = true)]
    public string? Done { get; set; }

    /// <summary>The language picked in the header.</summary>
    [BindProperty, FromForm]
    public string? Language { get; set; }

    /// <summary>The page whose header the language was picked in.</summary>
    [BindProperty, FromForm]
    public string? ReturnUrl { get; set; }

    public string? DoneMessage => Done switch
    {
        PasswordChanged => Resources.PageTexts.Account_PasswordChanged,
        _ => null,
    };

    public string? FullName { get; private set; }

    public string? Email { get; private set; }

    public bool IsAdministrator { get; private set; }

    /// <summary>This server can have passkeys (ADR-0026).</summary>
    public bool HasPasskeys => Account.PasskeysModel.AreAvailable(HttpContext);

    public IReadOnlyList<Session> Sessions { get; private set; } = [];

    public Guid? CurrentSessionId { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        FullName = user.FullName;
        Email = user.Email;
        IsAdministrator = User.IsAuthServerAdministrator();
        Sessions = await sessions.ListActiveAsync(user.Id, cancellationToken);
        CurrentSessionId = ServerSessions.SessionId(User);
        return Page();
    }

    /// <summary>The header's "Sign out", on every page that needs a session.</summary>
    public async Task<IActionResult> OnPostSignOutAsync()
    {
        await signInManager.SignOutAsync();
        return RedirectToPage("/Account/Login");
    }

    /// <summary>The header's language picker, on every page that needs a session (ADR-0016).</summary>
    public async Task<IActionResult> OnPostLanguageAsync()
    {
        await PageLanguage.PickAsync(HttpContext, Language);
        return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Index", pageHandler: null)!);
    }

    /// <summary>Ends every session of the user, this one included, and the refresh tokens apps hold (ADR-0002).</summary>
    public async Task<IActionResult> OnPostSignOutEverywhereAsync(CancellationToken cancellationToken)
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        await sessions.EndAllAsync(user, SessionEndCauses.User, cancellationToken);
        await HttpContext.SignOutAsync(AuthServerDefaults.AuthenticationScheme);
        return RedirectToPage("/Account/Login");
    }
}
