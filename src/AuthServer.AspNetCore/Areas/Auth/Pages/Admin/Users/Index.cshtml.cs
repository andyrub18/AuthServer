using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// The tenant's users, oldest first, a page at a time. A search posts its terms, which are often email addresses, so they stay out of
/// URLs and logs (ADR-0007); its next page posts them again.
/// </summary>
public sealed class IndexModel(UserAdminService users, UserManager<User> userManager, SessionService sessions, TimeProvider timeProvider)
    : PageModel
{
    public const int PageSize = 50;

    [BindProperty]
    public SearchModel Search { get; set; } = new();

    public IReadOnlyList<UserRow> Users { get; private set; } = [];

    /// <summary>The cursor of the next page; null on the last one.</summary>
    public Guid? Next { get; private set; }

    public string? Notice { get; private set; }

    public async Task OnGetAsync(string? done, CancellationToken cancellationToken)
    {
        Notice = done == "erased" ? "The user was erased." : null;
        await LoadAsync(cancellationToken);
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (ModelState.IsValid)
            await LoadAsync(cancellationToken);
        else
            // A status or cursor that doesn't bind: the form shows only errors about the whole search.
            ModelState.AddModelError(string.Empty, "The search isn't valid: start it again.");
        return Page();
    }

    /// <summary>Signs the user out everywhere: their sessions end at once, and their refresh tokens stop working (ADR-0002).</summary>
    public async Task<IActionResult> OnPostEndSessionsAsync(Guid userId, CancellationToken cancellationToken)
    {
        // Only the current tenant's users can be found.
        if (await userManager.FindByIdAsync(userId.ToString()) is not { } user)
            return NotFound();

        await sessions.EndAllAsync(user, SessionEndCauses.Administrator, cancellationToken);
        return RedirectToPage();
    }

    private async Task LoadAsync(CancellationToken cancellationToken)
    {
        var result = await users.SearchAsync(new UserSearch(Search.Query, Search.Status, Search.Cursor, PageSize), cancellationToken);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error);
            return;
        }

        var found = result.Value!.Items;
        var activeSessions = await sessions.CountActiveAsync([.. found.Select(user => user.Id)], cancellationToken);
        var now = timeProvider.GetUtcNow();
        Users =
        [
            .. found.Select(user => new UserRow(
                user.Id,
                user.Email,
                user.FullName,
                user.Status,
                user.EmailConfirmed,
                user.LockoutEnd > now,
                user.IsAdministrator,
                activeSessions.GetValueOrDefault(user.Id))),
        ];
        Next = result.Value.Next;
    }

    public sealed class SearchModel
    {
        /// <summary>Matched anywhere in the email address or the names, in any case.</summary>
        public string? Query { get; set; }

        public UserStatus? Status { get; set; }

        public Guid? Cursor { get; set; }
    }

    public sealed record UserRow(
        Guid Id, string? Email, string Name, UserStatus Status, bool EmailConfirmed, bool LockedOut, bool Administrator, int ActiveSessions);
}
