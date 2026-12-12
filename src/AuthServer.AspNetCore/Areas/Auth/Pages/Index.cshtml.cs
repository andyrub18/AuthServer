using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages;

public sealed class IndexModel(UserManager<User> userManager) : PageModel
{
    public string? FullName { get; private set; }

    public string? Email { get; private set; }

    public bool IsAdministrator { get; private set; }

    public async Task<IActionResult> OnGetAsync()
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        FullName = user.FullName;
        Email = user.Email;
        IsAdministrator = User.IsAuthServerAdministrator();
        return Page();
    }
}
