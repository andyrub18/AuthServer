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
    EmailComposer emailComposer,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    AuditService audit) : PageModel
{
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

        // The right password, and a second factor to come (ADR-0021): no session yet.
        if (result.RequiresTwoFactor)
            return RedirectToPage("./LoginCode", new { ReturnUrl = Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null });

        ModelState.AddModelError(string.Empty, await DescribeFailureAsync(result, cancellationToken));
        return Page();
    }

    private async Task<string> DescribeFailureAsync(IdentitySignInResult result, CancellationToken cancellationToken)
    {
        if (AuthServerSignInManager.IsRateLimited(result))
            return Resources.PageTexts.Common_TooManyAttempts;

        // A locked account gets the common answer, whose advice to wait shows for everyone (ADR-0023): its own text would tell that
        // the address has an account.
        // The sign-in manager answers NotAllowed for an unconfirmed account only once the password is right, after counting
        // wrong ones toward the lockout, so the message can't tell which addresses have accounts.
        // A disabled account gets the common answer: nothing the user can do about it here.
        if (result.IsNotAllowed
            && await userManager.FindByNameAsync(Input.Email) is { DisabledAt: null, EmailConfirmed: false } user)
            return await SendConfirmationAsync(user, cancellationToken);

        return Resources.PageTexts.Login_Invalid;
    }

    // ADR-0014: the right password, so a new confirmation link, once per interval. Only whoever typed the password sees these
    // answers, a mail failure included, so they tell nothing about which accounts exist.
    private async Task<string> SendConfirmationAsync(User user, CancellationToken cancellationToken)
    {
        if (!await actionTokens.MayRequestAsync(user, ActionPurpose.EmailVerification, cancellationToken))
            return Resources.PageTexts.Login_ConfirmLinkInEmail;

        // The password proved who this is: the link is the user's own doing (ADR-0006).
        audit.Identify(AuditActor.User(user.Id));
        var sent = await ActionEmail.SendAsync(
            user, tenantContext.Current!, ActionPurpose.EmailVerification, options: null, actionTokens, emailComposer, emailSender, Request, cancellationToken);
        return sent.Succeeded ? Resources.PageTexts.Login_ConfirmNewLinkSent : Resources.PageTexts.Login_ConfirmLinkNotSent;
    }

    public sealed class InputModel
    {
        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [EmailAddress(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Email))]
        public string Email { get; set; } = string.Empty;

        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;

        public bool RememberMe { get; set; }
    }
}
