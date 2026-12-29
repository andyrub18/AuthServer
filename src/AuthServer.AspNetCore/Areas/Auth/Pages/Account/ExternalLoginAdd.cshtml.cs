using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// An administrator links their own account to one at a connection's identity provider (ADR-0030): their password first, with a code
/// when they have an authenticator app, then a sign-in at the provider, which comes back to
/// <see cref="Endpoints.UpstreamCallbackEndpoint"/> in this same session. A connection added by mistake or by a thief links nobody here.
/// A directory has no page to go to (ADR-0035): this one asks for its password in the same form, and sends it only after theirs was right.
/// </summary>
public sealed class ExternalLoginAddModel(
    AuthServerSignInManager signInManager,
    AuthenticatorService authenticators,
    ExternalLoginService externalLogins,
    ConnectionService connections,
    AuditService audit) : PageModel
{
    /// <summary>The <c>action</c> of a refusal's <c>user.reauthentication_failed</c> event.</summary>
    internal const string Action = "external_login_add";

    // Both bind from the posted form only, never from a query string, and never as a handler's parameters: Razor Pages logs those at Trace.
    [BindProperty, FromForm]
    public string? Password { get; set; }

    [BindProperty, FromForm]
    public string? Code { get; set; }

    // A directory's account: its address and its password.
    [BindProperty, FromForm]
    public string? Address { get; set; }

    [BindProperty, FromForm]
    public string? DirectoryPassword { get; set; }

    /// <summary>Whether the connection is to a directory, so the page asks for the two above.</summary>
    public bool AsksDirectory { get; private set; }

    /// <summary>The connection's name.</summary>
    public string Name { get; private set; } = string.Empty;

    public string? Email { get; private set; }

    /// <summary>Whether the user has an authenticator app, so the page asks a code with the password (ADR-0021).</summary>
    public bool AsksCode { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, CancellationToken cancellationToken) =>
        await LoadAsync(id, cancellationToken) is { Result: { } refusal } ? refusal : Page();

    /// <summary>The password, and a code when there's an authenticator; then on to the provider, or to the directory.</summary>
    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        var (user, connection, refusal) = await LoadAsync(id, cancellationToken);
        if (refusal is not null)
            return refusal;
        if (ServerSessions.SessionId(User) is not { } sessionId)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        if (string.IsNullOrEmpty(Password))
            return AskPassword(Resources.PageTexts.Common_PasswordMissing);
        if (AsksDirectory && (string.IsNullOrEmpty(DirectoryPassword) || string.IsNullOrWhiteSpace(Address)))
            return AskPassword(Resources.PageTexts.Validation_Required);
        if (AsksDirectory && !new EmailAddressAttribute().IsValid(Address))
            return AskPassword(Resources.PageTexts.Validation_Email);

        var check = await CurrentPassword.CheckAsync(signInManager, authenticators, audit, user!, Password, Code, Action, target: null);
        if (check.SessionEnded)
            return Challenge(AuthServerDefaults.AuthenticationScheme);
        if (!check.Succeeded)
            return AskPassword(check.Message);
        if (AsksDirectory)
            return await LinkDirectoryAsync(user!, connection!);

        // Internal, so not a constructor parameter of this public class. A fresh sign-in there: this one says whose account it is.
        var provider = HttpContext.RequestServices.GetRequiredService<UpstreamProvider>();
        var journey = new UpstreamJourney(Url.Page("./ExternalLogins", pageHandler: null)!, IsPersistent: false, sessionId);
        return await provider.SendAsync(connection!, journey, fresh: true)
            ? new EmptyResult()
            : AskPassword(Resources.PageTexts.Provider_Unreachable);
    }

    // Through ADR-0023's limits, as a sign-in: this page too sends passwords to the directory.
    private async Task<IActionResult> LinkDirectoryAsync(User user, ConnectionDetails connection)
    {
        // Internal, so not a constructor parameter of this public class.
        var directory = HttpContext.RequestServices.GetRequiredService<LdapProvider>();

        using var turn = await signInManager.EnterDirectoryAsync(Address!);
        if (turn.IsRefused)
            return AskPassword(Resources.PageTexts.Common_TooManyAttempts);

        var (result, current) = await directory.AskAsync(connection, Address!, DirectoryPassword!);
        if (result.Answer is not { } answer)
        {
            // As at the sign-in page: these are guesses at someone's work password too.
            var isDown = result.Outcome is UpstreamOutcome.Unreachable;
            if (!isDown)
                turn.CountFailure();
            await signInManager.RecordProviderRefusalAsync(
                connection.Id, AuditReasons.ProviderRefused, error: result.Error, actor: AuditActor.User(user.Id));
            return AskPassword(isDown ? Resources.PageTexts.Provider_Unreachable : Resources.PageTexts.Directory_Invalid);
        }

        // A password changed since this session began ended it: then nothing is linked.
        var stamp = User.FindFirst(signInManager.Options.ClaimsIdentity.SecurityStampClaimType)?.Value;
        return stamp is null ? Challenge(AuthServerDefaults.AuthenticationScheme)
            : await externalLogins.LinkOwnAsync(user, current, answer.Identity.Subject, stamp) switch
            {
                ExternalLoginAddition.Added => RedirectToPage("./ExternalLogins", new { done = ExternalLoginsModel.Added }),
                ExternalLoginAddition.AlreadyLinked => RedirectToPage("./ExternalLogins", new { problem = ExternalLoginsModel.AlreadyLinked }),
                _ => RedirectToPage("./ExternalLogins", new { problem = SignInProblem.Refused }),
            };
    }

    // The administrator and the connection, or where to send them instead. Nobody else has this page.
    private async Task<(User? User, ConnectionDetails? Connection, IActionResult? Result)> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        var user = await signInManager.UserManager.GetUserAsync(User);
        if (user is null)
            return (null, null, Challenge(AuthServerDefaults.AuthenticationScheme));
        if (!user.IsAdministrator || await connections.FindAsync(id, cancellationToken) is not { Enabled: true } connection)
            return (null, null, NotFound());

        Name = connection.Name;
        Email = user.Email;
        AsksCode = user.TwoFactorEnabled;
        AsksDirectory = connection.Kind is ConnectionKind.Ldap;
        var linked = (await externalLogins.ListAsync(user, cancellationToken)).Any(login => login.ConnectionId == id);
        return (user, connection, linked ? RedirectToPage("./ExternalLogins") : null);
    }

    private PageResult AskPassword(string error)
    {
        ModelState.Clear();
        ModelState.AddModelError(string.Empty, error);
        return Page();
    }
}
