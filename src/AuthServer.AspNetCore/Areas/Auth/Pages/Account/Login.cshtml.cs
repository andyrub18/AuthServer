using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using IdentitySignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

public sealed class LoginModel(AuthServerSignInManager signInManager, UserManager<User> userManager) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync()
    {
        if (!ModelState.IsValid)
            return Page();

        var result = await signInManager.PasswordSignInAsync(Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: true);
        if (result.Succeeded)
            return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Index")!);

        ModelState.AddModelError(string.Empty, await DescribeFailureAsync(result));
        return Page();
    }

    private async Task<string> DescribeFailureAsync(IdentitySignInResult result)
    {
        if (result.IsLockedOut)
            return "Too many failed attempts. Try again in a few minutes.";

        // Identity reports an unconfirmed email before checking the password. Only say so when the
        // password is right, so the message can't be used to find out which addresses have accounts.
        // A disabled account gets the common answer: nothing the user can do about it here.
        if (result.IsNotAllowed
            && await userManager.FindByNameAsync(Input.Email) is { DisabledAt: null, EmailConfirmed: false } user
            && await userManager.CheckPasswordAsync(user, Input.Password))
            return "Confirm your email address before signing in. The link is in the email we sent you.";

        return "Invalid email or password.";
    }

    public sealed class InputModel
    {
        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        public bool RememberMe { get; set; }
    }
}
