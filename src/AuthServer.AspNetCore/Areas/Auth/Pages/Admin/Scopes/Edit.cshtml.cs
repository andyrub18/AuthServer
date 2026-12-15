using AuthServer.Core.ApiScopes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Scopes;

public sealed class EditModel(ScopeService scopes) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public string Id { get; private set; } = string.Empty;

    public string Name { get; private set; } = string.Empty;

    public async Task<IActionResult> OnGetAsync(string id, CancellationToken cancellationToken)
    {
        if (await scopes.FindAsync(id, cancellationToken) is not { } scope)
            return NotFound();

        Id = scope.Id;
        Name = scope.Name;
        Input = new InputModel
        {
            DisplayName = scope.DisplayName,
            Description = scope.Description,
            Resources = TextLines.Join(scope.Resources),
        };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(string id, CancellationToken cancellationToken)
    {
        if (await scopes.FindAsync(id, cancellationToken) is not { } scope)
            return NotFound();

        Id = scope.Id;
        Name = scope.Name;

        var result = await scopes.UpdateAsync(
            id,
            new ScopeUpdate(Input.DisplayName, Input.Description, TextLines.Split(Input.Resources)),
            cancellationToken);

        if (result.Succeeded)
            return RedirectToPage("./Index");

        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    public sealed class InputModel
    {
        public string? DisplayName { get; set; }

        public string? Description { get; set; }

        public string? Resources { get; set; }
    }
}
