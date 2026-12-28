using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Clients;

/// <summary>Deletes a client after a confirmation (ADR-0007): OpenIddict deletes its grants and tokens with it.</summary>
public sealed class DeleteModel(ClientService clients) : PageModel
{
    public string Id { get; private set; } = string.Empty;

    public string ClientId { get; private set; } = string.Empty;

    public string? DisplayName { get; private set; }

    public ClientType Type { get; private set; }

    /// <summary>The client may provision the tenant's users with SCIM (ADR-0032): they stay without it.</summary>
    public bool HoldsScim { get; private set; }

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken cancellationToken) =>
        await LoadAsync(id, cancellationToken) ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();

        var result = await clients.DeleteAsync(id, forAdminApi: false, cancellationToken);
        if (result.Succeeded || result.Code == ClientService.NotFound.Code)
            return RedirectToPage("./Index");

        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    private async Task<bool> LoadAsync(string id, CancellationToken cancellationToken)
    {
        if (await clients.FindAsync(id, cancellationToken) is not { } client)
            return false;

        Id = client.Id;
        ClientId = client.ClientId;
        DisplayName = client.DisplayName;
        Type = client.Type;
        HoldsScim = client.ApiScopes.Contains(AdminScopes.ScimManage);
        return true;
    }
}
