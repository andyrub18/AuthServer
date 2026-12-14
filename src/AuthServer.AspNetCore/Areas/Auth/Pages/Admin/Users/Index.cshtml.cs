using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

public sealed class IndexModel(UserManager<User> userManager, SessionService sessions, TimeProvider timeProvider) : PageModel
{
    public const int PageSize = 200;

    public IReadOnlyList<UserRow> Users { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken cancellationToken)
    {
        var query = userManager.Users.OrderBy(user => user.Email).Take(PageSize);
        // The EF Core store's queries are async-enumerable; this keeps the page off a blocking database call.
        var users = query is IAsyncEnumerable<User> asyncQuery ? await asyncQuery.ToListAsync(cancellationToken) : [.. query];
        var activeSessions = await sessions.CountActiveAsync([.. users.Select(user => user.Id)], cancellationToken);

        var now = timeProvider.GetUtcNow();
        Users =
        [
            .. users.Select(user => new UserRow(
                user.Id,
                user.Email,
                user.FullName,
                user.Status,
                user.EmailConfirmed,
                user.LockoutEnd > now,
                user.IsAdministrator,
                activeSessions.GetValueOrDefault(user.Id))),
        ];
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

    public sealed record UserRow(
        Guid Id, string? Email, string Name, UserStatus Status, bool EmailConfirmed, bool LockedOut, bool Administrator, int ActiveSessions);
}
