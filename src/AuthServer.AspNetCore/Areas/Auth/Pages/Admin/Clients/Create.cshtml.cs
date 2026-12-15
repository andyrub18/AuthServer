using System.ComponentModel.DataAnnotations;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Clients;

public sealed class CreateModel(ClientService clients, ScopeService scopes) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public IReadOnlyList<ScopeSummary> AvailableScopes { get; private set; } = [];

    public CreatedClient? Created { get; private set; }

    public async Task OnGetAsync(CancellationToken cancellationToken) =>
        AvailableScopes = await scopes.ListAsync(cancellationToken);

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        AvailableScopes = await scopes.ListAsync(cancellationToken);
        if (!ModelState.IsValid)
            return Page();

        var result = await clients.CreateAsync(
            new ClientInput(
                Input.ClientId,
                Input.DisplayName,
                Input.Type,
                TextLines.Split(Input.RedirectUris),
                TextLines.Split(Input.PostLogoutRedirectUris),
                Input.Scopes,
                Input.HomeUri),
            cancellationToken);

        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error);
            return Page();
        }

        Created = result.Value;
        // The answer shows the new secret: no cache keeps it.
        Response.Headers.CacheControl = "no-store";
        return Page();
    }

    public sealed class InputModel
    {
        [Required]
        public string ClientId { get; set; } = string.Empty;

        [Required]
        public string DisplayName { get; set; } = string.Empty;

        public ClientType Type { get; set; } = ClientType.Public;

        // Checked by ClientService: service and API clients have none, the others at least one.
        public string? RedirectUris { get; set; }

        public string? PostLogoutRedirectUris { get; set; }

        public string? HomeUri { get; set; }

        public List<string> Scopes { get; set; } = [];
    }
}
