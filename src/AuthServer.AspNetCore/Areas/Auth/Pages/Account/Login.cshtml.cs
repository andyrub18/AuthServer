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

/// <summary>
/// Signing in: with an email address and a password, whose second step is <see cref="LoginCodeModel"/>'s, or with a passkey, which is
/// a complete sign-in (ADR-0026).
/// </summary>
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

    // The passkey form's. They bind from the posted form only, never from a query string, and never as a handler's
    // parameters: Razor Pages logs those at Trace.
    [BindProperty, FromForm]
    public string? PasskeyAnswer { get; set; }

    [BindProperty, FromForm]
    public string? PasskeyChallenge { get; set; }

    [BindProperty, FromForm]
    public bool RememberMe { get; set; }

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

    /// <summary>
    /// A passkey's answer, from the button or the email field's autofill. Every refusal gets one text, and the page comes back with a
    /// new challenge.
    /// </summary>
    public async Task<IActionResult> OnPostPasskeyAsync(CancellationToken cancellationToken)
    {
        // The password form's fields aren't in this one: nothing to say about them.
        ModelState.Clear();
        Input = new InputModel { RememberMe = RememberMe };

        var signIn = await signInManager.SignInWithPasskeyAsync(PasskeyAnswer, PasskeyChallenge, RememberMe, secondStep: false);
        if (signIn.Outcome == PasskeyOutcome.Succeeded)
            return LocalRedirect(Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Index")!);

        ModelState.AddModelError(string.Empty, signIn switch
        {
            { Outcome: PasskeyOutcome.RateLimited } => Resources.PageTexts.Common_TooManyAttempts,
            { Outcome: PasskeyOutcome.EmailUnconfirmed, User: { } user } => await SendConfirmationAsync(user, cancellationToken),
            _ => Resources.PageTexts.Passkey_Refused,
        });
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

    // ADR-0014: the right password, or the user's passkey, so a new confirmation link, once per interval. Only whoever has one of them
    // sees these answers, a mail failure included, so they tell nothing about which accounts exist.
    private async Task<string> SendConfirmationAsync(User user, CancellationToken cancellationToken)
    {
        if (!await actionTokens.MayRequestAsync(user, ActionPurpose.EmailVerification, cancellationToken))
            return Resources.PageTexts.Login_ConfirmLinkInEmail;

        // That proved who this is: the link is the user's own doing (ADR-0006).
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
