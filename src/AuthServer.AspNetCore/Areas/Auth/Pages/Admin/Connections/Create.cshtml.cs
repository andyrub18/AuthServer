using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>
/// Creates a connection to an identity provider (ADR-0030, ADR-0034). It starts disabled unless the form says otherwise: the provider only
/// accepts it once it has the addresses that the next page shows.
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

        var input = SamlSettings.Fill(
            new ConnectionInput(
                Input.Kind!.Value,
                Input.Name,
                NullIfEmpty(Input.ClientId),
                NullIfEmpty(ClientSecret),
                TextLines.Split(Input.Domains),
                NullIfEmpty(Input.DirectoryId),
                NullIfEmpty(Input.Issuer),
                Input.CreateUsers,
                Input.Required,
                Input.TrustsSecondFactor,
                Input.Enabled,
                NullIfEmpty(Input.SignInUrl),
                NullIfEmpty(Input.Certificates) is { } certificates ? [certificates] : null,
                NullIfEmpty(Input.SubjectAttribute)),
            NullIfEmpty(Input.Metadata), out var error);
        if (input is null)
            return Refused([error!]);

        var result = await connections.CreateAsync(input, cancellationToken);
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

        public string? ClientId { get; set; }

        /// <summary>The provider's document, for SAML alone, as the fields after it. ConnectionService checks which kind needs what.</summary>
        public string? Metadata { get; set; }

        public string? SignInUrl { get; set; }

        /// <summary>One or more, as PEM or base64.</summary>
        public string? Certificates { get; set; }

        public string? SubjectAttribute { get; set; }
    }
}
