using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;
using IdentitySignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Signing in: with an email address and a password, whose second step is <see cref="LoginCodeModel"/>'s, or with a passkey, which is
/// a complete sign-in (ADR-0026). In a tenant with identity providers of its own (ADR-0030), the page asks for the address first: one in
/// a provider's domains goes there, any other goes on to the password. That depends on the domain alone, never on whether the address
/// has an account. A directory has no page of its own to go to (ADR-0035): this one asks for its password, in a form of its own.
/// </summary>
public sealed class LoginModel(
    AuthServerSignInManager signInManager,
    UserManager<User> userManager,
    ActionTokenService actionTokens,
    EmailComposer emailComposer,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    AuditService audit,
    ConnectionService connections) : PageModel
{
    /// <summary>The <see cref="Way"/> that asks for the password at once.</summary>
    public const string PasswordWay = "password";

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

    // The first form's, in a tenant with identity providers: the address, or the button of one.
    [BindProperty, FromForm]
    public string? Address { get; set; }

    [BindProperty, FromForm]
    public Guid? Connection { get; set; }

    /// <summary>The password that <see cref="Directory"/> checks. It goes nowhere else, and no other password goes there.</summary>
    [BindProperty, FromForm]
    public string? DirectoryPassword { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? ReturnUrl { get; set; }

    /// <summary>An app asked for a sign-in now, not one from before: so is the identity provider.</summary>
    [BindProperty(SupportsGet = true)]
    public bool Fresh { get; set; }

    [BindProperty(SupportsGet = true)]
    public string? Way { get; set; }

    /// <summary>Why the browser came back from an identity provider without a session, as a fixed code: only known codes show a message.</summary>
    [BindProperty(SupportsGet = true)]
    public string? Problem { get; set; }

    public string? ProblemMessage => HttpMethods.IsGet(Request.Method) ? SignInProblem.Describe(Problem) : null;

    /// <summary>The tenant's identity providers that sign users in now, a button each.</summary>
    public IReadOnlyList<ConnectionDetails> Connections { get; private set; } = [];

    /// <summary>The first form: the address alone.</summary>
    public bool AsksAddress { get; private set; }

    /// <summary>The directory whose password the page asks for; null when it asks for another.</summary>
    public ConnectionDetails? Directory { get; private set; }

    private string LocalReturnUrl => Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : Url.Page("/Index", pageHandler: null)!;

    // Internal, so not a constructor parameter of this public class.
    private UpstreamProvider Provider => HttpContext.RequestServices.GetRequiredService<UpstreamProvider>();

    public async Task OnGetAsync(CancellationToken cancellationToken)
    {
        await LoadConnectionsAsync(cancellationToken);
        AsksAddress = Connections.Count > 0 && Way != PasswordWay;
    }

    /// <summary>
    /// The first form, in a tenant with identity providers: on to one of them, or to the password. The address goes to neither in a URL:
    /// the provider asks for it again, and the password's form comes as this request's answer.
    /// </summary>
    public async Task<IActionResult> OnPostContinueAsync(CancellationToken cancellationToken)
    {
        // The password form's fields aren't in this one: nothing to say about them.
        ModelState.Clear();
        await LoadConnectionsAsync(cancellationToken);
        AsksAddress = Connections.Count > 0;

        ConnectionDetails? connection;
        if (Connection is { } id)
        {
            // Gone, or turned off, since the page was shown: the page comes back without its button.
            connection = Connections.FirstOrDefault(candidate => candidate.Id == id);
            if (connection is null)
                return Page();
        }
        else
        {
            if (AddressProblem() is { } problem)
            {
                ModelState.AddModelError(string.Empty, problem);
                return Page();
            }

            connection = Connections.FirstOrDefault(candidate => candidate.Serves(Address));
        }

        if (connection is null)
        {
            AsksAddress = false;
            Input = new InputModel { Email = Address!.Trim(), RememberMe = RememberMe };
            return Page();
        }

        if (connection.Kind is ConnectionKind.Ldap)
        {
            AsksAddress = false;
            Directory = connection;
            return Page();
        }

        if (await Provider.SendAsync(connection, new UpstreamJourney(LocalReturnUrl, RememberMe), Fresh))
            return new EmptyResult();

        ModelState.AddModelError(string.Empty, Resources.PageTexts.Provider_Unreachable);
        return Page();
    }

    /// <summary>
    /// The address and the password of a directory's account (ADR-0035). Whatever the directory refuses gets one text. What comes after a
    /// right password is as after an identity provider's answer.
    /// </summary>
    public async Task<IActionResult> OnPostDirectoryAsync(CancellationToken cancellationToken)
    {
        // The password form's fields aren't in this one: nothing to say about them.
        ModelState.Clear();
        await LoadConnectionsAsync(cancellationToken);
        Directory = Connections.FirstOrDefault(candidate => candidate.Id == Connection && candidate.Kind is ConnectionKind.Ldap);
        if (Directory is null)
        {
            // Gone, or turned off, since the page was shown.
            AsksAddress = Connections.Count > 0;
            return Page();
        }

        if ((AddressProblem() ?? (string.IsNullOrEmpty(DirectoryPassword) ? Resources.PageTexts.Validation_Required : null)) is { } problem)
        {
            ModelState.AddModelError(string.Empty, problem);
            return Page();
        }

        var signIn = await signInManager.SignInWithDirectoryAsync(Directory, Address!, DirectoryPassword!, RememberMe);
        switch (signIn.Outcome)
        {
            case ProviderOutcome.Succeeded:
                return LocalRedirect(LocalReturnUrl);
            case ProviderOutcome.SecondStep:
                return RedirectToPage("./LoginCode", new { ReturnUrl = Url.IsLocalUrl(ReturnUrl) ? ReturnUrl : null });
        }

        ModelState.AddModelError(string.Empty, signIn switch
        {
            { Outcome: ProviderOutcome.RateLimited } => Resources.PageTexts.Common_TooManyAttempts,
            { Outcome: ProviderOutcome.Unreachable } => Resources.PageTexts.Provider_Unreachable,
            { Outcome: ProviderOutcome.Unknown } => Resources.PageTexts.Directory_Invalid,
            { Refusal: AuditReasons.EmailUnconfirmed, User: { } user } => await SendConfirmationAsync(user, cancellationToken),
            { Refusal: AuditReasons.NoAccount } => Resources.PageTexts.Provider_NoAccount,
            _ => Resources.PageTexts.Provider_Refused,
        });
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        await LoadConnectionsAsync(cancellationToken);
        if (!ModelState.IsValid)
            return Page();

        var result = await signInManager.PasswordSignInAsync(Input.Email, Input.Password, Input.RememberMe, lockoutOnFailure: true);
        if (result.Succeeded)
            return LocalRedirect(LocalReturnUrl);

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
        await LoadConnectionsAsync(cancellationToken);
        AsksAddress = Connections.Count > 0;

        var signIn = await signInManager.SignInWithPasskeyAsync(PasskeyAnswer, PasskeyChallenge, RememberMe, secondStep: false);
        if (signIn.Outcome == PasskeyOutcome.Succeeded)
            return LocalRedirect(LocalReturnUrl);

        ModelState.AddModelError(string.Empty, signIn switch
        {
            { Outcome: PasskeyOutcome.RateLimited } => Resources.PageTexts.Common_TooManyAttempts,
            { Outcome: PasskeyOutcome.EmailUnconfirmed, User: { } user } => await SendConfirmationAsync(user, cancellationToken),
            _ => Resources.PageTexts.Passkey_Refused,
        });
        return Page();
    }

    private string? AddressProblem() =>
        string.IsNullOrWhiteSpace(Address) ? Resources.PageTexts.Validation_Required
        : new EmailAddressAttribute().IsValid(Address) ? null
        : Resources.PageTexts.Validation_Email;

    private async Task LoadConnectionsAsync(CancellationToken cancellationToken) =>
        Connections = await connections.ListEnabledAsync(cancellationToken);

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

    // ADR-0014: the right password, here or at a directory, or the user's passkey, so a new confirmation link.
    private async Task<string> SendConfirmationAsync(User user, CancellationToken cancellationToken) =>
        await ConfirmationLink.RequestAsync(
            user, tenantContext.Current!, actionTokens, emailComposer, emailSender, audit, Request, cancellationToken) switch
        {
            ConfirmationLinkOutcome.Sent => Resources.PageTexts.Login_ConfirmNewLinkSent,
            ConfirmationLinkOutcome.SentBefore => Resources.PageTexts.Login_ConfirmLinkInEmail,
            ConfirmationLinkOutcome.AdministratorSends => Resources.PageTexts.Login_ConfirmAskAdministrator,
            _ => Resources.PageTexts.Login_ConfirmLinkNotSent,
        };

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
