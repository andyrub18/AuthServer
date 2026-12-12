using System.ComponentModel.DataAnnotations;
using AuthServer.Core.ApiScopes;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Scopes;

public sealed class CreateModel(ScopeService scopes) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return Page();

        var result = await scopes.CreateAsync(
            new ScopeInput(Input.Name, Input.DisplayName, Input.Description, TextLines.Split(Input.Resources)),
            cancellationToken);

        if (result.Succeeded)
            return RedirectToPage("./Index");

        foreach (var error in result.Errors)
            ModelState.AddModelError(string.Empty, error);
        return Page();
    }

    public sealed class InputModel
    {
        [Required]
        public string Name { get; set; } = string.Empty;

        public string? DisplayName { get; set; }

        public string? Description { get; set; }

        public string? Resources { get; set; }
    }
}
