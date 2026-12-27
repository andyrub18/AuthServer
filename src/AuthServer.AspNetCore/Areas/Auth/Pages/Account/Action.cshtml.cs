using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Localization;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Where every emailed link leads (ADR-0003). Opening the link only shows what it does: mail scanners open links too, and must not
/// use them up. The form's POST uses it, once. A link that sets a password asks for it; a refused password leaves the link working.
/// </summary>
public sealed class ActionModel(
    ActionTokenService actionTokens,
    ClientService clients,
    UserManager<User> userManager,
    PasskeyService passkeys,
    ITenantContext tenantContext) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? Token { get; set; }

    [BindProperty]
    public PasswordInput Input { get; set; } = new();

    public PendingAction? Pending { get; private set; }

    /// <summary>The link that was just used; null until then.</summary>
    public ActionToken? Used { get; private set; }

    /// <summary>The app to go back to, when the link was sent for one that still has this address.</summary>
    public ClientReturn? Return { get; private set; }

    /// <summary>
    /// The password is set, and failed sign-ins had locked the account, which the new password doesn't end (ADR-0014): the page says to
    /// wait, or the sign-in page's one answer (ADR-0023) would read as if the new password were wrong. Only the link's holder sees it.
    /// </summary>
    public bool LockedOut { get; private set; }

    /// <summary>
    /// The password is set, and the account has this many passkeys, which still sign in (ADR-0026): the page says so, since whoever
    /// knew the old password could have added one.
    /// </summary>
    public int PasskeysLeft { get; private set; }

    public string? Error { get; private set; }

    public bool SetsPassword => Pending?.Token.Actions.Contains(UserActions.SetPassword) == true;

    public bool ChangesEmail => Pending?.Token.Actions.Contains(UserActions.ChangeEmail) == true;

    /// <summary>The fewest characters of a new password in this tenant (ADR-0024), for the hint.</summary>
    public int RequiredLength => tenantContext.Current?.PasswordMinLength ?? PasswordRules.DefaultMinLength;

    public async Task OnGetAsync(CancellationToken cancellationToken)
    {
        KeepTokenPrivate();
        Pending = await actionTokens.FindAsync(Token, cancellationToken);
        if (Pending is null)
            Error = Resources.PageTexts.Action_Invalid;
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        KeepTokenPrivate();
        Pending = await actionTokens.FindAsync(Token, cancellationToken);
        if (Pending is null)
        {
            Error = Resources.PageTexts.Action_Invalid;
            return Page();
        }

        if (SetsPassword && !string.Equals(Input.Password, Input.ConfirmPassword, StringComparison.Ordinal))
        {
            ModelState.AddModelError($"{nameof(Input)}.{nameof(PasswordInput.ConfirmPassword)}", Resources.PageTexts.Action_PasswordsDontMatch);
            return Page();
        }

        // The password rules first, in the page's language: Core's messages are English. Core checks them again.
        var refused = SetsPassword ? await Texts.CheckPasswordAsync(userManager, Pending.User, Input.Password, RequiredLength) : [];
        if (refused.Count == 0)
        {
            var result = await actionTokens.UseAsync(Token, SetsPassword ? Input.Password : null, cancellationToken);
            if (result.Code == ActionTokenService.PasswordRejected.Code)
                refused = [Resources.PageTexts.Password_Rejected];
            else if (!result.Succeeded)
            {
                Error = Texts.LinkFailure(result.Code);
                return Page();
            }
            else
            {
                Used = result.Value;
                LockedOut = SetsPassword && await userManager.IsLockedOutAsync(Pending.User);
                PasskeysLeft = SetsPassword && PasskeysModel.AreAvailable(HttpContext) ? await passkeys.CountAsync(Pending.User, cancellationToken) : 0;
            }
        }

        if (refused.Count > 0)
        {
            foreach (var error in refused)
                ModelState.AddModelError($"{nameof(Input)}.{nameof(PasswordInput.Password)}", error);
            return Page();
        }

        // The client is looked up again now: an address removed from it since the link was sent isn't offered.
        if (Used?.ClientId is { } clientId)
            Return = await clients.FindReturnAsync(clientId, Used.RedirectUri, cancellationToken);
        return Page();
    }

    // The token is in this page's URL: keep it out of caches, and out of the Referer of the page's own requests.
    private void KeepTokenPrivate()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
    }

    public sealed class PasswordInput
    {
        [DataType(DataType.Password)]
        public string? Password { get; set; }

        [DataType(DataType.Password)]
        public string? ConfirmPassword { get; set; }
    }
}
