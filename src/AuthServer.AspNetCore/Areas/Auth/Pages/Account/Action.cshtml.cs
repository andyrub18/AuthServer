using System.ComponentModel.DataAnnotations;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Where every emailed link leads (ADR-0003). Opening the link only shows what it does: mail scanners open links too, and must not
/// use them up. The form's POST uses it, once. A link that sets a password asks for it; a refused password leaves the link working.
/// </summary>
public sealed class ActionModel(ActionTokenService actionTokens, ClientService clients) : PageModel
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

    public string? Error { get; private set; }

    public bool SetsPassword => Pending?.Token.Actions.Contains(UserActions.SetPassword) == true;

    public bool ChangesEmail => Pending?.Token.Actions.Contains(UserActions.ChangeEmail) == true;

    public async Task OnGetAsync(CancellationToken cancellationToken)
    {
        KeepTokenPrivate();
        Pending = await actionTokens.FindAsync(Token, cancellationToken);
        if (Pending is null)
            Error = ActionTokenService.InvalidLink;
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        KeepTokenPrivate();
        Pending = await actionTokens.FindAsync(Token, cancellationToken);
        if (Pending is null)
        {
            Error = ActionTokenService.InvalidLink;
            return Page();
        }

        if (SetsPassword && !string.Equals(Input.Password, Input.ConfirmPassword, StringComparison.Ordinal))
        {
            ModelState.AddModelError($"{nameof(Input)}.{nameof(PasswordInput.ConfirmPassword)}", "The passwords don't match.");
            return Page();
        }

        var result = await actionTokens.UseAsync(Token, SetsPassword ? Input.Password : null, cancellationToken);
        if (result.Code == ActionTokenService.PasswordRejected.Code)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError($"{nameof(Input)}.{nameof(PasswordInput.Password)}", error);
            return Page();
        }

        if (!result.Succeeded)
        {
            Error = result.Errors[0];
            return Page();
        }

        // The client is looked up again now: an address removed from it since the link was sent isn't offered.
        Used = result.Value;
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
        [Display(Name = "New password")]
        public string? Password { get; set; }

        [DataType(DataType.Password)]
        [Display(Name = "Confirm the password")]
        public string? ConfirmPassword { get; set; }
    }
}
