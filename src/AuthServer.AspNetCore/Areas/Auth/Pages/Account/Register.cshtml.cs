using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Localization;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

public sealed class RegisterModel(
    UserManager<User> userManager,
    ActionTokenService actionTokens,
    AuditService audit,
    EmailComposer emailComposer,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    TimeProvider timeProvider) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public bool Registered { get; private set; }

    /// <summary>
    /// The account was created, but its email couldn't be sent. "Forgot your password?" sends a new link: the sign-in page can't,
    /// since the account has no password yet (ADR-0019).
    /// </summary>
    public bool EmailNotSent { get; private set; }

    /// <summary>An account already uses the address: the page offers "Forgot your password?" (ADR-0019).</summary>
    public bool EmailTaken { get; private set; }

    // Only tenants that opened sign-up have this page.
    private bool SignUpOpen => tenantContext.Current?.SignUp == SignUpMode.Open;

    public IActionResult OnGet() => SignUpOpen ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!SignUpOpen)
            return NotFound();

        if (!ModelState.IsValid)
            return Page();

        // ADR-0023: before the address is looked up, so a refusal tells nothing about it.
        if (!await HttpContext.RequestServices.GetRequiredService<RequestLimits>().MayAskForEmailAsync())
        {
            ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_TooManyAttempts);
            return Page();
        }

        var user = new User
        {
            UserName = Input.Email,
            Email = Input.Email,
            FirstName = Input.FirstName.Trim(),
            LastName = Input.LastName.Trim(),
            CreatedAt = timeProvider.GetUtcNow(),
        };

        // No password (ADR-0019): whoever signs up may not hold the inbox, so the password is chosen through the emailed link.
        var result = await userManager.CreateAsync(user);
        if (!result.Succeeded)
        {
            // Identity's codes, in the page's language. The email doubles as the user name, so a duplicate is reported twice: once is shown.
            var errors = result.Errors.Select(error => Texts.Describe(error, tenantContext.Current!.PasswordMinLength)).Distinct(StringComparer.Ordinal);
            foreach (var error in errors)
                ModelState.AddModelError(string.Empty, error);
            EmailTaken = result.Errors.Any(error => error.Code is nameof(IdentityErrorDescriber.DuplicateEmail) or nameof(IdentityErrorDescriber.DuplicateUserName));
            return Page();
        }

        // The new user registered themselves, and the link that follows is theirs too.
        audit.Identify(AuditActor.User(user.Id));
        await audit.RecordAsync(new AuditRecord(AuditActions.UserRegistered, AuditSubject.User(user.Id)));

        // A send that failed was logged by the user's id (ADR-0013). Sign-up already says when an address is taken, so saying the
        // email wasn't sent tells no more.
        var sent = await ActionEmail.SendRegistrationAsync(
            user, tenantContext.Current!, actionTokens, emailComposer, emailSender, Request, cancellationToken);
        EmailNotSent = !sent.Succeeded;
        Registered = true;
        return Page();
    }

    public sealed class InputModel
    {
        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [StringLength(UserAdminService.MaxNameLength, ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_TooLong))]
        public string FirstName { get; set; } = string.Empty;

        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [StringLength(UserAdminService.MaxNameLength, ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_TooLong))]
        public string LastName { get; set; } = string.Empty;

        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [EmailAddress(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Email))]
        public string Email { get; set; } = string.Empty;
    }
}
