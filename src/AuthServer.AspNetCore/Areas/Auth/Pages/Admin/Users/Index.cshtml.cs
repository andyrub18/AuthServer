using System.Security.Claims;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

public sealed class IndexModel(UserManager<User> userManager, TimeProvider timeProvider) : PageModel
{
    public const int PageSize = 200;

    public IReadOnlyList<UserRow> Users { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken cancellationToken)
    {
        var administrators = (await userManager.GetUsersForClaimAsync(new Claim(AdminClaims.Type, AdminClaims.Global)))
            .Select(user => user.Id)
            .ToHashSet();

        var query = userManager.Users.OrderBy(user => user.Email).Take(PageSize);
        // The EF Core store's queries are async-enumerable; this keeps the page off a blocking database call.
        var users = query is IAsyncEnumerable<User> asyncQuery ? await asyncQuery.ToListAsync(cancellationToken) : [.. query];

        var now = timeProvider.GetUtcNow();
        Users =
        [
            .. users.Select(user => new UserRow(
                user.Email,
                user.FullName,
                user.EmailConfirmed,
                user.LockoutEnd > now,
                administrators.Contains(user.Id))),
        ];
    }

    public sealed record UserRow(string? Email, string Name, bool EmailConfirmed, bool LockedOut, bool Administrator);
}
