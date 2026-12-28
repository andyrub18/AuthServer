using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>
/// Creates a connection to an identity provider (ADR-0030). It starts disabled unless the form says otherwise: the provider only
/// accepts it once it has the redirect URI, which the next page shows.
/// </summary>
public sealed class CreateModel(
    ConnectionService connections, AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit)
    : ConnectionPageModel(signInManager, authenticators, audit)
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    /// <summary>The provider's client secret. Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a secret never works in a URL.
    public string? ClientSecret { get; set; }

    public Task OnGetAsync() => LoadAsksCodeAsync();

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        await LoadAsksCodeAsync();
        if (!ModelState.IsValid)
            return Page();
        if (await PasswordRefusalAsync(AdministratorPassword.ConnectionCreate) is { } refusal)
            return refusal;

        var result = await connections.CreateAsync(
            new ConnectionInput(
                Input.Kind!.Value,
                Input.Name,
                Input.ClientId,
                ClientSecret ?? string.Empty,
                TextLines.Split(Input.Domains),
                NullIfEmpty(Input.DirectoryId),
                NullIfEmpty(Input.Issuer),
                Input.CreateUsers,
                Input.Required,
                Input.TrustsSecondFactor,
                Input.Enabled),
            cancellationToken);
        return result.Succeeded
            ? RedirectToPage("./Edit", new { id = result.Value!.Id, done = EditModel.Created })
            : Refused(result.Errors);
    }

    private static string? NullIfEmpty(string? value) => string.IsNullOrWhiteSpace(value) ? null : value;

    public sealed class InputModel : ConnectionRules
    {
        [Required]
        public ConnectionKind? Kind { get; set; } = ConnectionKind.Entra;

        public string? DirectoryId { get; set; }

        public string? Issuer { get; set; }

        [Required]
        public string Name { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Client id")]
        public string ClientId { get; set; } = string.Empty;
    }
}
