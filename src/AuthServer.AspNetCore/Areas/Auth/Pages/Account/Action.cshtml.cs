using AuthServer.Core.ActionTokens;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

/// <summary>
/// Where every emailed link leads (ADR-0003). Opening the link only shows what it does: mail scanners open links too, and must not
/// use them up. The button's POST uses it, once.
/// </summary>
public sealed class ActionModel(ActionTokenService actionTokens) : PageModel
{
    [BindProperty(SupportsGet = true)]
    public string? Token { get; set; }

    public PendingAction? Pending { get; private set; }

    public bool Done { get; private set; }

    public string? Error { get; private set; }

    public async Task OnGetAsync(CancellationToken cancellationToken)
    {
        KeepTokenPrivate();
        Pending = await actionTokens.FindAsync(Token, cancellationToken);
        if (Pending is null)
            Error = ActionTokenService.InvalidLink;
    }

    public async Task OnPostAsync(CancellationToken cancellationToken)
    {
        KeepTokenPrivate();
        var result = await actionTokens.UseAsync(Token, cancellationToken);
        Done = result.Succeeded;
        Error = result.Errors.FirstOrDefault();
    }

    // The token is in this page's URL: keep it out of caches, and out of the Referer of the page's own requests.
    private void KeepTokenPrivate()
    {
        Response.Headers.CacheControl = "no-store";
        Response.Headers["Referrer-Policy"] = "no-referrer";
    }
}
