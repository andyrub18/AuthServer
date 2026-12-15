using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Clients;

/// <summary>
/// Replaces a client's secret after a confirmation (ADR-0007). The old secret stops at once and the client's own tokens are revoked.
/// The console may do it for a client that holds admin scopes; the admin API may not.
/// </summary>
public sealed class SecretModel(ClientService clients) : PageModel
{
    public string Id { get; private set; } = string.Empty;

    public string ClientId { get; private set; } = string.Empty;

    public ClientType Type { get; private set; }

    /// <summary>Shown once, after the replacement.</summary>
    public string? NewSecret { get; private set; }

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken cancellationToken) =>
        await LoadAsync(id, cancellationToken) ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();

        var result = await clients.RotateSecretAsync(id, forAdminApi: false, cancellationToken);
        if (result.Code == ClientService.NotFound.Code)
            return NotFound();

        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error);
            return Page();
        }

        NewSecret = result.Value;
        // The answer shows the new secret: no cache keeps it.
        Response.Headers.CacheControl = "no-store";
        return Page();
    }

    private async Task<bool> LoadAsync(string id, CancellationToken cancellationToken)
    {
        if (await clients.FindAsync(id, cancellationToken) is not { } client)
            return false;

        Id = client.Id;
        ClientId = client.ClientId;
        Type = client.Type;
        return true;
    }
}
