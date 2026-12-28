using System.ComponentModel.DataAnnotations;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Clients;

public sealed class EditModel(ClientService clients, ScopeService scopes) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string Id { get; private set; } = string.Empty;

    public string ClientId { get; private set; } = string.Empty;

    public ClientType Type { get; private set; }

    public IReadOnlyList<ScopeSummary> AvailableScopes { get; private set; } = [];

    /// <summary>The client may provision the tenant's users with SCIM (ADR-0032): its page shows the addresses that a directory asks for.</summary>
    public bool HoldsScim { get; private set; }

    /// <summary>Set when this change gave the client its first admin scope, which replaced its secret (ADR-0007). Shown once.</summary>
    public string? NewSecret { get; private set; }

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken, populateInput: true))
            return NotFound();

        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken, populateInput: false))
            return NotFound();

        if (!ModelState.IsValid)
            return Page();

        var result = await clients.UpdateAsync(
            id,
            new ClientUpdate(
                Input.DisplayName,
                TextLines.Split(Input.RedirectUris),
                TextLines.Split(Input.PostLogoutRedirectUris),
                Input.Scopes,
                Input.HomeUri),
            cancellationToken);

        if (result.Succeeded && result.Value is null)
            return RedirectToPage("./Index");

        if (result.Succeeded)
        {
            NewSecret = result.Value;
            HoldsScim = Input.Scopes.Contains(AdminScopes.ScimManage);
            // The answer shows the new secret: no cache keeps it.
            Response.Headers.CacheControl = "no-store";
            return Page();
        }

        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    private async Task<bool> LoadAsync(string id, CancellationToken cancellationToken, bool populateInput)
    {
        if (await clients.FindAsync(id, cancellationToken) is not { } client)
            return false;

        Id = client.Id;
        ClientId = client.ClientId;
        Type = client.Type;
        HoldsScim = client.ApiScopes.Contains(AdminScopes.ScimManage);
        AvailableScopes = await scopes.ListAsync(cancellationToken);

        if (populateInput)
        {
            Input = new InputModel
            {
                DisplayName = client.DisplayName ?? string.Empty,
                RedirectUris = TextLines.Join(client.RedirectUris),
                PostLogoutRedirectUris = TextLines.Join(client.PostLogoutRedirectUris),
                HomeUri = client.HomeUri,
                Scopes = [.. client.ApiScopes],
            };
        }

        return true;
    }

    public sealed class InputModel
    {
        [Required]
        public string DisplayName { get; set; } = string.Empty;

        // Checked by ClientService: service and API clients have none, the others at least one.
        public string? RedirectUris { get; set; }

        public string? PostLogoutRedirectUris { get; set; }

        public string? HomeUri { get; set; }

        public List<string> Scopes { get; set; } = [];
    }
}
