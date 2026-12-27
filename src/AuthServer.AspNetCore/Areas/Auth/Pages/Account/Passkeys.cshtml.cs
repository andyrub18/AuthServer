using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// The account's passkeys (ADR-0026): the user's own name for each, when it was added and when it was last used. Adding and removing
/// have pages of their own, which ask for the password. There's no such page on a server without passkeys (an IP address).
/// </summary>
public sealed class PasskeysModel(UserManager<User> userManager, PasskeyService passkeys) : PageModel
{
    /// <summary>The <c>done</c> codes.</summary>
    public const string Added = "added";

    public const string Removed = "removed";

    [BindProperty(SupportsGet = true)]
    public string? Done { get; set; }

    public string? DoneMessage => Done switch
    {
        Added => Resources.PageTexts.Passkeys_Added,
        Removed => Resources.PageTexts.Passkeys_Removed,
        _ => null,
    };

    public IReadOnlyList<PasskeySummary> Passkeys { get; private set; } = [];

    public bool IsFull => Passkeys.Count >= PasskeyService.MaxPerUser;

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if (!AreAvailable(HttpContext))
            return NotFound();

        var user = await userManager.GetUserAsync(User);
        if (user is null)
            return Challenge(AuthServerDefaults.AuthenticationScheme);

        Passkeys = await passkeys.ListAsync(user, cancellationToken);
        return Page();
    }

    // Internal, so not a constructor parameter of a public class.
    internal static bool AreAvailable(HttpContext context) => context.RequestServices.GetRequiredService<PasskeyCeremonies>().Available;
}
