using AuthServer.Core.ApiScopes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Scopes;

/// <summary>Deletes an API scope that no client is allowed (ADR-0007): the page names the clients to take it off first.</summary>
public sealed class DeleteModel(ScopeService scopes) : PageModel
{
    public string Id { get; private set; } = string.Empty;

    public string Name { get; private set; } = string.Empty;

    /// <summary>The client ids of the clients allowed the scope.</summary>
    public IReadOnlyList<string> ClientIds { get; private set; } = [];

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken cancellationToken) =>
        await LoadAsync(id, cancellationToken) ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();

        var result = await scopes.DeleteAsync(id, cancellationToken);
        if (result.Succeeded || result.Code == ScopeService.NotFound.Code)
            return RedirectToPage("./Index");

        // A client was given the scope since the page was shown: list it.
        ClientIds = await scopes.ClientsAllowedAsync(Name, cancellationToken);
        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    private async Task<bool> LoadAsync(string id, CancellationToken cancellationToken)
    {
        if (await scopes.FindAsync(id, cancellationToken) is not { } scope)
            return false;

        Id = scope.Id;
        Name = scope.Name;
        ClientIds = await scopes.ClientsAllowedAsync(scope.Name, cancellationToken);
        return true;
    }
}
