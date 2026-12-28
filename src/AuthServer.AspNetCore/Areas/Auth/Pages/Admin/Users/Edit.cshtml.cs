using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Directories;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;

/// <summary>
/// One user: their names, language and email address (ADR-0007), the links they can be sent, and disabling, enabling and signing them
/// out everywhere (ADR-0004). The console manages AuthServer's administrators too, but an administrator can't disable themselves or
/// change their own email address: either would lock them out, and the tenant might have no other administrator. Changing another
/// administrator's address, sending them a link or disabling them asks for one's own password (ADR-0011). So does removing their
/// authenticator app and passkeys (ADR-0021, ADR-0026), whether a second factor is required of them (ADR-0028), and removing one of their
/// links to an identity provider (ADR-0030).
/// </summary>
public sealed class EditModel(
    UserAdminService users,
    UserManager<User> userManager,
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    PasskeyService passkeys,
    ExternalLoginService externalLogins,
    DirectoryService directory,
    ClientService clients,
    AuditService audit,
    SessionService sessions,
    ActionTokenService actionTokens,
    EmailComposer emailComposer,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    TimeProvider timeProvider) : PageModel
{
    // What a redirect after an action reports: a fixed code in the URL, never anything the user typed.
    private static readonly Dictionary<string, string> Notices = new(StringComparer.Ordinal)
    {
        ["saved"] = "Saved.",
        ["email_changed"] = "Saved. The new address is unverified: the user's sessions ended, and they sign in again once they verify it. "
            + "Send them a verification link.",
        ["disabled"] = "The user is disabled: their sessions ended, their tokens were revoked and their links stopped working.",
        ["enabled"] = "The user can sign in again.",
        ["signed_out"] = "The user's sessions ended and their tokens were revoked.",
        ["link_sent"] = "The link was sent to the user's email address.",
        ["mfa_removed"] = "The user's authenticator app, recovery codes and passkeys are removed: their sessions ended and their tokens "
            + "were revoked. If two-step sign-in is required of them, they set up an authenticator app at their next sign-in.",
        ["mfa_required"] = "Two-step sign-in is now required of this user. Where they signed in with their password alone, they sign in "
            + "again.",
        ["mfa_not_required"] = "This user no longer has a requirement of their own. The tenant's still holds, if it has one.",
        ["external_login_removed"] = "The link is removed: the user's sessions ended and their tokens were revoked. Unless they administer "
            + "the tenant, the provider links them again at their next sign-in there, if it still answers for their address.",
    };

    [BindProperty]
    public InputModel Input { get; set; } = new();

    /// <summary>The signed-in administrator's own password, for an action on another administrator (ADR-0011). Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a password never works in a URL.
    public string? YourPassword { get; set; }

    /// <summary>A code from the signed-in administrator's authenticator app, or a recovery code, with their password (ADR-0021).</summary>
    [BindProperty, FromForm]
    public string? YourCode { get; set; }

    /// <summary>The signed-in administrator has an authenticator app: their password comes with a code.</summary>
    public bool AsksCode { get; private set; }

    /// <summary>The user has an authenticator app (ADR-0021).</summary>
    public bool MfaEnabled { get; private set; }

    /// <summary>The tenant requires a second factor of every user (ADR-0021).</summary>
    public bool TenantRequiresMfa => tenantContext.Current?.Mfa == MfaPolicy.Required;

    /// <summary>The user has a requirement of their own (ADR-0028).</summary>
    public bool UserRequiresMfa { get; private set; }

    /// <summary>How many passkeys the user has (ADR-0026). Their names are the user's own, and never shown here.</summary>
    public int Passkeys { get; private set; }

    /// <summary>The user's links to identity providers (ADR-0030).</summary>
    public IReadOnlyList<ExternalLoginSummary> ExternalLogins { get; private set; } = [];

    /// <summary>A directory created or changed the user with SCIM (ADR-0032).</summary>
    public bool Provisioned { get; private set; }

    /// <summary>The client that manages the user for their directory: its client id. Null without one, or once it's deleted.</summary>
    public string? Directory { get; private set; }

    /// <summary>The user is disabled, and their directory did it: it may enable them again.</summary>
    public bool DisabledByDirectory { get; private set; }

    public Guid Id { get; private set; }

    public string? Email { get; private set; }

    public UserStatus Status { get; private set; }

    public bool EmailConfirmed { get; private set; }

    public bool LockedOut { get; private set; }

    /// <summary>100 wrong passwords in a row (ADR-0024): only a new password lets the user sign in again.</summary>
    public bool PasswordBlocked { get; private set; }

    public bool Administrator { get; private set; }

    public DateTimeOffset CreatedAt { get; private set; }

    public int ActiveSessions { get; private set; }

    /// <summary>The signed-in administrator is looking at their own account.</summary>
    public bool IsSelf { get; private set; }

    /// <summary>The user is another administrator: what could take over, lock out or weaken their account asks for one's password.</summary>
    public bool AsksPassword { get; private set; }

    /// <summary>The links this user can be sent now: none while disabled.</summary>
    public IReadOnlyList<ActionPurpose> Links { get; private set; } = [];

    public string? Notice { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, string? done, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        Input = InputModel.From(user);
        Notice = done is not null ? Notices.GetValueOrDefault(done) : null;
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        if (!ModelState.IsValid)
            return Page();

        // A new address is unverified and ends the user's sessions: their own, here, with no way back in.
        var emailChanges = users.ChangesEmail(user, Input.Email);
        if (IsSelf && emailChanges)
            return Refused(user, ["You can't change your own email address: ask another administrator."], keepInput: true);
        if (emailChanges && await PasswordRefusalAsync(user, AdministratorPassword.EmailChange, keepInput: true) is { } refusal)
            return refusal;

        var before = user.Email;
        // Every field is on the form: an empty one clears that value, and the service refuses an empty email address.
        var result = await users.UpdateAsync(
            user,
            new UserChanges(Input.Email ?? string.Empty, Input.FirstName ?? string.Empty, Input.LastName ?? string.Empty, Input.Language ?? string.Empty),
            cancellationToken);
        if (!result.Succeeded)
            return Refused(user, result.Errors, keepInput: true);

        var emailChanged = !string.Equals(before, result.Value!.Email, StringComparison.Ordinal);
        return RedirectToPage(new { id, done = emailChanged ? "email_changed" : "saved" });
    }

    public async Task<IActionResult> OnPostDisableAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        if (IsSelf)
            return Refused(user, ["You can't disable your own account: ask another administrator."]);
        if (await PasswordRefusalAsync(user, AdministratorPassword.Disable) is { } refusal)
            return refusal;

        await users.DisableAsync(user, cancellationToken);
        return RedirectToPage(new { id, done = "disabled" });
    }

    public async Task<IActionResult> OnPostEnableAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        var result = await users.EnableAsync(user);
        return result.Succeeded ? RedirectToPage(new { id, done = "enabled" }) : Refused(user, result.Errors);
    }

    /// <summary>Ends every session of the user and revokes their tokens (ADR-0002). For one's own account, this session ends too.</summary>
    public async Task<IActionResult> OnPostEndSessionsAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        await sessions.EndAllAsync(user, SessionEndCauses.Administrator, cancellationToken);
        return RedirectToPage(new { id, done = "signed_out" });
    }

    /// <summary>
    /// Removes the user's authenticator app and recovery codes (ADR-0021), and their passkeys (ADR-0026): their sessions end and their
    /// tokens are revoked. One's own go on one's account pages, which ask for a code.
    /// </summary>
    public async Task<IActionResult> OnPostRemoveMfaAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        if (IsSelf)
            return Refused(user, ["Remove your own authenticator app and passkeys on your account page."]);
        if (await PasswordRefusalAsync(user, AdministratorPassword.RemoveMfa) is { } refusal)
            return refusal;

        await authenticators.ResetAsync(user);
        return RedirectToPage(new { id, done = "mfa_removed" });
    }

    /// <summary>
    /// Removes the user's link to an identity provider (ADR-0030): their sessions end and their tokens are revoked. One's own go on
    /// one's account page.
    /// </summary>
    public async Task<IActionResult> OnPostRemoveExternalLoginAsync(Guid id, Guid loginId)
    {
        if (await LoadAsync(id, CancellationToken.None) is not { } user)
            return NotFound();

        if (IsSelf)
            return Refused(user, ["Remove your own links on your account page."]);
        if (await PasswordRefusalAsync(user, AdministratorPassword.RemoveExternalLogin) is { } refusal)
            return refusal;

        // Gone already is what was asked for.
        await externalLogins.RemoveAsync(user, loginId);
        return RedirectToPage(new { id, done = "external_login_removed" });
    }

    /// <summary>Requires a second factor of this user, whatever the tenant's setting (ADR-0028). Not a field of the form that saves names.</summary>
    public Task<IActionResult> OnPostRequireMfaAsync(Guid id, CancellationToken cancellationToken) =>
        SetMfaRequiredAsync(id, required: true, cancellationToken);

    /// <summary>Takes the user's own requirement away (ADR-0028). The tenant's still holds.</summary>
    public Task<IActionResult> OnPostStopRequiringMfaAsync(Guid id, CancellationToken cancellationToken) =>
        SetMfaRequiredAsync(id, required: false, cancellationToken);

    private async Task<IActionResult> SetMfaRequiredAsync(Guid id, bool required, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        if (IsSelf)
            return Refused(user, ["You can't change whether two-step sign-in is required of you: ask another administrator."]);
        if (await PasswordRefusalAsync(user, AdministratorPassword.MfaRequirement) is { } refusal)
            return refusal;

        var result = await users.UpdateAsync(user, new UserChanges(MfaRequired: required), cancellationToken);
        return result.Succeeded
            ? RedirectToPage(new { id, done = required ? "mfa_required" : "mfa_not_required" })
            : Refused(user, result.Errors);
    }

    /// <summary>Emails the user a link (ADR-0003): their earlier unused links for the same purpose stop working.</summary>
    public async Task<IActionResult> OnPostSendLinkAsync(Guid id, string? purpose, CancellationToken cancellationToken)
    {
        if (await LoadAsync(id, cancellationToken) is not { } user)
            return NotFound();

        if (Status is UserStatus.Disabled)
            return Refused(user, ["The user is disabled: enable them first."]);

        // Parsed here: a value that doesn't bind must not fall back to the enum's first member.
        if (!Enum.TryParse<ActionPurpose>(purpose, out var parsed) || !Links.Contains(parsed))
            return Refused(user, ["This link doesn't fit the user's account as it is now."]);
        if (await PasswordRefusalAsync(user, AdministratorPassword.Link) is { } refusal)
            return refusal;

        var sent = await ActionEmail.SendAsync(user, tenantContext.Current!, parsed, options: null, actionTokens, emailComposer, emailSender, Request, cancellationToken);
        if (!sent.Succeeded)
        {
            // Logged by the user's id (ADR-0013). Issuing the unsent link ended an earlier one of its kind (ADR-0003).
            return Refused(user, ["The email couldn't be sent: try again later. An earlier link of this kind no longer works."]);
        }

        return RedirectToPage(new { id, done = "link_sent" });
    }

    /// <summary>
    /// The links that fit the account: an invitation until a password is set, then a new password. While the address is unconfirmed,
    /// a link that verifies it and sets a new password comes first: a password set before the address was verified, such as a
    /// seeded one or one from a registration before ADR-0019, may not be its owner's, and verifying alone would keep it (ADR-0004).
    /// Verifying alone fits an address an administrator changed. None while disabled.
    /// </summary>
    public static IReadOnlyList<ActionPurpose> LinksFor(User user) => user.Status switch
    {
        UserStatus.Invited => [ActionPurpose.Invitation],
        UserStatus.Active when !user.EmailConfirmed => [ActionPurpose.Invitation, ActionPurpose.EmailVerification],
        UserStatus.Active => [ActionPurpose.PasswordReset],
        _ => [],
    };

    // Only the current tenant's users are found, and erased users aren't.
    private async Task<User?> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await users.FindAsync(id) is not { } user)
            return null;

        Id = user.Id;
        Email = user.Email;
        Status = user.Status;
        EmailConfirmed = user.EmailConfirmed;
        LockedOut = user.LockoutEnd > timeProvider.GetUtcNow();
        PasswordBlocked = user.IsPasswordBlocked;
        Administrator = user.IsAdministrator;
        CreatedAt = user.CreatedAt;
        ActiveSessions = (await sessions.CountActiveAsync([user.Id], cancellationToken)).GetValueOrDefault(user.Id);
        IsSelf = userManager.GetUserId(User) == user.Id.ToString();
        AsksPassword = AdministratorPassword.IsAsked(user, IsSelf);
        AsksCode = AsksPassword && await AdministratorPassword.AsksCodeAsync(signInManager, User);
        MfaEnabled = user.TwoFactorEnabled;
        UserRequiresMfa = user.MfaRequired;
        Passkeys = await passkeys.CountAsync(user, cancellationToken);
        ExternalLogins = await externalLogins.ListAsync(user, cancellationToken);
        Links = LinksFor(user);
        if ((await directory.FindAsync(user, cancellationToken)).Link is { } link)
        {
            Provisioned = true;
            Directory = link.ClientId is { } clientId ? (await clients.FindAsync(clientId.ToString(), cancellationToken))?.ClientId : null;
            DisabledByDirectory = user.DisabledAt is not null && link.DisabledByDirectory;
        }

        return user;
    }

    // ADR-0011: null when the action may go on; otherwise the page, refusing it. Asked only for another administrator.
    private async Task<PageResult?> PasswordRefusalAsync(User user, string action, bool keepInput = false)
    {
        if (!AsksPassword)
            return null;
        if (string.IsNullOrEmpty(YourPassword))
            return Refused(user, [AdministratorPassword.Missing], keepInput);

        return await AdministratorPassword.RefusalAsync(signInManager, authenticators, audit, User, YourPassword, YourCode, action, user.Id)
            is { } refusal
            ? Refused(user, [refusal], keepInput)
            : null;
    }

    // The actions other than saving post no form fields: their page shows the user as stored, without the form's validation.
    private PageResult Refused(User user, IEnumerable<string> errors, bool keepInput = false)
    {
        if (!keepInput)
        {
            ModelState.Clear();
            Input = InputModel.From(user);
        }

        foreach (var error in errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    public sealed class InputModel
    {
        [Required]
        [EmailAddress]
        public string Email { get; set; } = string.Empty;

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "First name")]
        public string? FirstName { get; set; }

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "Last name")]
        public string? LastName { get; set; }

        [StringLength(UserAdminService.MaxLanguageLength)]
        public string? Language { get; set; }

        public static InputModel From(User user) => new()
        {
            Email = user.Email ?? string.Empty,
            FirstName = user.FirstName,
            LastName = user.LastName,
            Language = user.Language,
        };
    }
}
