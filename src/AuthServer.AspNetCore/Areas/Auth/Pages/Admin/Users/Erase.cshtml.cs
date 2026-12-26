using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// Erases a user after a confirmation (ADR-0007): their sessions, grants, tokens, links, claims and logins go, and their row is wiped but
/// kept, so their id is never reused. An administrator can't erase themselves, and erasing another administrator asks for one's own
/// password (ADR-0011).
/// </summary>
public sealed class EraseModel(
    UserAdminService users, UserManager<User> userManager, AuthServerSignInManager signInManager, AuthenticatorService authenticators,
    AuditService audit) : PageModel
{
    /// <summary>The signed-in administrator's own password, to erase another administrator (ADR-0011). Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a password never works in a URL.
    public string? YourPassword { get; set; }

    /// <summary>A code from the signed-in administrator's authenticator app, or a recovery code, with their password (ADR-0021).</summary>
    [BindProperty, FromForm]
    public string? YourCode { get; set; }

    /// <summary>The signed-in administrator has an authenticator app: their password comes with a code.</summary>
    public bool AsksCode { get; private set; }

    public Guid Id { get; private set; }

    public string? Email { get; private set; }

    public string Name { get; private set; } = string.Empty;

    public bool IsSelf { get; private set; }

    /// <summary>The user is another administrator: erasing them asks for one's password.</summary>
    public bool AsksPassword { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id)
    {
        if (await LoadAsync(id) is null)
            return NotFound();

        return Page();
    }

    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id) is not { } user)
            return NotFound();

        if (IsSelf)
        {
            ModelState.AddModelError(string.Empty, "You can't erase your own account: ask another administrator.");
            return Page();
        }

        if (AsksPassword && string.IsNullOrEmpty(YourPassword))
        {
            ModelState.AddModelError(string.Empty, AdministratorPassword.Missing);
            return Page();
        }

        if (AsksPassword && await AdministratorPassword.RefusalAsync(
                signInManager, authenticators, audit, User, YourPassword!, YourCode, AdministratorPassword.Erase, user.Id) is { } refusal)
        {
            ModelState.AddModelError(string.Empty, refusal);
            return Page();
        }

        // False when another request erased the user first: the outcome is the same.
        await users.EraseAsync(user, cancellationToken);
        return RedirectToPage("./Index", new { done = "erased" });
    }

    private async Task<User?> LoadAsync(Guid id)
    {
        if (await users.FindAsync(id) is not { } user)
            return null;

        Id = user.Id;
        Email = user.Email;
        Name = user.FullName;
        IsSelf = userManager.GetUserId(User) == user.Id.ToString();
        AsksPassword = AdministratorPassword.IsAsked(user, IsSelf);
        AsksCode = AsksPassword && await AdministratorPassword.AsksCodeAsync(signInManager, User);
        return user;
    }
}
