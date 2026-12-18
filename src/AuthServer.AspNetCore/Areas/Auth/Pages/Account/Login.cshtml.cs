using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using IdentitySignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

public sealed class LoginModel(
    AuthServerSignInManager signInManager,
    UserManager<User> userManager,
    ActionTokenService actionTokens,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    AuditService audit) : PageModel
{
    private const string ConfirmFirst = "Confirm your email address before signing in.";

    [BindProperty]
    public InputModel Input { get; set; } = new();

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return Page();

        var result = await signInManager.PasswordSignInAsync(Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: true);
        if (result.Succeeded)
            return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Index")!);

        ModelState.AddModelError(string.Empty, await DescribeFailureAsync(result, cancellationToken));
        return Page();
    }

    private async Task<string> DescribeFailureAsync(IdentitySignInResult result, CancellationToken cancellationToken)
    {
        if (result.IsLockedOut)
            return "Too many failed attempts. Try again in a few minutes.";

        // The sign-in manager answers NotAllowed for an unconfirmed account only once the password is right, after counting
        // wrong ones toward the lockout, so the message can't tell which addresses have accounts.
        // A disabled account gets the common answer: nothing the user can do about it here.
        if (result.IsNotAllowed
            && await userManager.FindByNameAsync(Input.Email) is { DisabledAt: null, EmailConfirmed: false } user)
            return await SendConfirmationAsync(user, cancellationToken);

        return "Invalid email or password.";
    }

    // ADR-0014: the right password, so a new confirmation link, once per interval. Only whoever typed the password sees these
    // answers, a mail failure included, so they tell nothing about which accounts exist.
    private async Task<string> SendConfirmationAsync(User user, CancellationToken cancellationToken)
    {
        if (!await actionTokens.MayRequestAsync(user, ActionPurpose.EmailVerification, cancellationToken))
            return $"{ConfirmFirst} The link is in the email we sent you.";

        // The password proved who this is: the link is the user's own doing (ADR-0006).
        audit.Identify(AuditActor.User(user.Id));
        try
        {
            await ActionEmail.SendAsync(
                user, tenantContext.Current!, ActionPurpose.EmailVerification, options: null, actionTokens, emailSender, Request, cancellationToken);
            return $"{ConfirmFirst} We've sent you a new link.";
        }
        catch (EmailNotSentException)
        {
            return $"{ConfirmFirst} We couldn't send a new link: try again in a few minutes.";
        }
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
