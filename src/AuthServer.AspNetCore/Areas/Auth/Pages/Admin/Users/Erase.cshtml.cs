using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// Erases a user after a confirmation (ADR-0007): their sessions, grants, tokens, links, claims and logins go, and their row is wiped but
/// kept, so their id is never reused. An administrator can't erase themselves.
/// </summary>
public sealed class EraseModel(UserAdminService users, UserManager<User> userManager) : PageModel
{
    public Guid Id { get; private set; }

    public string? Email { get; private set; }

    public string Name { get; private set; } = string.Empty;

    public bool IsSelf { get; private set; }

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
        return user;
    }
}
