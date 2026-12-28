using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// The account's links to the tenant's identity providers (ADR-0030). Only an administrator adds or removes their own, each on a page
/// that asks for the password: the others are linked by their address as they sign in, and an administrator removes their links.
/// </summary>
public sealed class ExternalLoginsModel(UserManager<User> userManager, ExternalLoginService externalLogins, ConnectionService connections) : PageModel
{
    /// <summary>The <c>done</c> codes.</summary>
    public const string Added = "added";

    public const string Removed = "removed";

    /// <summary>A <c>problem</c> code, next to those of a sign-in.</summary>
    internal const string AlreadyLinked = "already_linked";

    [BindProperty(SupportsGet = true)]
    public string? Done { get; set; }

    /// <summary>Why the browser came back from an identity provider without a link, as a fixed code.</summary>
    [BindProperty(SupportsGet = true)]
    public string? Problem { get; set; }

    public string? DoneMessage => Done switch
    {
        Added => Resources.PageTexts.ExternalLogins_Added,
        Removed => Resources.PageTexts.ExternalLogins_Removed,
        _ => null,
    };

    public string? ProblemMessage => Problem == AlreadyLinked ? Resources.PageTexts.ExternalLogins_AlreadyLinked : SignInProblem.Describe(Problem);

    public IReadOnlyList<ExternalLoginSummary> Logins { get; private set; } = [];

    /// <summary>The user is an administrator, who changes their own links.</summary>
    public bool MayChange { get; private set; }

    /// <summary>The connections an administrator can still link their account to.</summary>
    public IReadOnlyList<ConnectionDetails> Linkable { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        var user = await userManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        Logins = await externalLogins.ListAsync(user, cancellationToken);
        MayChange = user.IsAdministrator;
        if (MayChange)
            Linkable = [.. (await connections.ListEnabledAsync(cancellationToken)).Where(connection => Logins.All(login => login.ConnectionId != connection.Id))];
        return Page();
    }
}
