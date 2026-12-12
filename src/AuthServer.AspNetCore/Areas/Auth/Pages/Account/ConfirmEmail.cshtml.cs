using System.Text;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

public sealed class ConfirmEmailModel(UserManager<User> userManager) : PageModel
{
    public bool Confirmed { get; private set; }

    public async Task OnGetAsync(string? userId, string? code)
    {
        if (userId is null || code is null || await userManager.FindByIdAsync(userId) is not { } user)
            return;

        string token;
        try
        {
            token = Encoding.UTF8.GetString(WebEncoders.Base64UrlDecode(code));
        }
        catch (FormatException)
        {
            return;
        }

        Confirmed = (await userManager.ConfirmEmailAsync(user, token)).Succeeded;
    }
}
