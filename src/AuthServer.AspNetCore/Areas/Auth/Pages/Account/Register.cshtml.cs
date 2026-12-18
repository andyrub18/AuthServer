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

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

public sealed class RegisterModel(
    UserManager<User> userManager,
    ActionTokenService actionTokens,
    AuditService audit,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    TimeProvider timeProvider) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public bool Registered { get; private set; }

    /// <summary>The account was created, but its confirmation email couldn't be sent: signing in sends a new one (ADR-0014).</summary>
    public bool EmailNotSent { get; private set; }

    // Only tenants that opened sign-up have this page.
    private bool SignUpOpen => tenantContext.Current?.SignUp == SignUpMode.Open;

    public IActionResult OnGet() => SignUpOpen ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!SignUpOpen)
            return NotFound();

        if (!ModelState.IsValid)
            return Page();

        var user = new User
        {
            UserName = Input.Email,
            Email = Input.Email,
            FirstName = Input.FirstName.Trim(),
            LastName = Input.LastName.Trim(),
            CreatedAt = timeProvider.GetUtcNow(),
        };

        var result = await userManager.CreateAsync(user, Input.Password);
        if (!result.Succeeded)
        {
            // The email doubles as the user name, so Identity reports a duplicate twice; show it once.
            var errors = result.Errors.Where(error => error.Code != nameof(IdentityErrorDescriber.DuplicateUserName));
            foreach (var error in errors)
                ModelState.AddModelError(string.Empty, error.Description);
            return Page();
        }

        // The new user registered themselves, and the verification link that follows is theirs too.
        audit.Identify(AuditActor.User(user.Id));
        await audit.RecordAsync(new AuditRecord(AuditActions.UserRegistered, AuditSubject.User(user.Id)));

        try
        {
            await ActionEmail.SendAsync(
                user, tenantContext.Current!, ActionPurpose.EmailVerification, options: null, actionTokens, emailSender, Request, cancellationToken);
        }
        catch (EmailNotSentException)
        {
            // Logged by the user's id (ADR-0013). Sign-up already says when an address is taken, so this tells no more.
            EmailNotSent = true;
        }

        Registered = true;
        return Page();
    }

    public sealed class InputModel
    {
        [Required]
        [StringLength(100)]
        [Display(Name = "First name")]
        public string FirstName { get; set; } = string.Empty;

        [Required]
        [StringLength(100)]
        [Display(Name = "Last name")]
        public string LastName { get; set; } = string.Empty;

        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [Required]
        [DataType(DataType.Password)]
        public string Password { get; set; } = string.Empty;
    }
}
