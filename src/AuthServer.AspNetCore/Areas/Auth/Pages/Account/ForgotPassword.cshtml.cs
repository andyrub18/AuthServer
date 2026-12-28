using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Localization;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// "Forgot your password?" (ADR-0014). Every well-formed address gets the same answer, whether an account has it or not, and
/// whether its email goes or not. The link is issued during the request; its email is sent in the background, so the answer's time
/// doesn't depend on the mail server.
/// </summary>
public sealed class ForgotPasswordModel(
    UserManager<User> userManager,
    ActionTokenService actionTokens,
    ITenantContext tenantContext,
    AuditService audit,
    IOptions<ActionTokenSettings> settings,
    ConnectionService connections) : PageModel
{
    // The address comes from the posted form only, never from a URL.
    [BindProperty, FromForm]
    public InputModel Input { get; set; } = new();

    /// <summary>The answer is shown: the same one for every address.</summary>
    public bool Answered { get; private set; }

    /// <summary>How long the link works, in words, in the page's language: "1 hour".</summary>
    public string Lifetime => Durations.Describe(settings.Value.PasswordResetLifetime, PageLanguage.Of(HttpContext));

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return Page();

        // ADR-0023: before the address is looked up, so a refusal tells nothing about it.
        if (!await HttpContext.RequestServices.GetRequiredService<RequestLimits>().MayAskForEmailAsync())
        {
            ModelState.AddModelError(string.Empty, Resources.PageTexts.Common_TooManyAttempts);
            return Page();
        }

        // Nobody proved who they are, whoever the browser is signed in as (ADR-0006).
        audit.Identify(AuditActor.Anonymous);

        // No email for an address without an account, an erased or disabled user, one whose identity provider is the only way in
        // (ADR-0030), one whose address a directory gave and nobody has proven (ADR-0033), or a link asked for less than the interval ago.
        if (await userManager.FindByEmailAsync(Input.Email) is { DisabledAt: null } user
            && !await connections.IsOnlyWayInAsync(user, cancellationToken))
        {
            var purpose = LinkFor(user);
            if (await actionTokens.MayRequestAsync(user, purpose, cancellationToken))
                await ActionEmail.QueueRequestedAsync(user, tenantContext.Current!, purpose, actionTokens, Request, cancellationToken);
        }

        Answered = true;
        return Page();
    }

    /// <summary>
    /// The link a user who forgot their password gets, as the console's: a verified address gets a reset, and an unverified one, or
    /// an invited user's, the link that also verifies it, since the link reaching the address proves it (ADR-0004, ADR-0014).
    /// </summary>
    public static ActionPurpose LinkFor(User user) =>
        user is { Status: UserStatus.Active, EmailConfirmed: true } ? ActionPurpose.PasswordReset : ActionPurpose.Invitation;

    public sealed class InputModel
    {
        [Required(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Required))]
        [EmailAddress(ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_Email))]
        [StringLength(ActionTokenService.MaxEmailLength, ErrorMessageResourceType = typeof(Resources.PageTexts), ErrorMessageResourceName = nameof(Resources.PageTexts.Validation_TooLong))]
        public string Email { get; set; } = string.Empty;
    }
}
