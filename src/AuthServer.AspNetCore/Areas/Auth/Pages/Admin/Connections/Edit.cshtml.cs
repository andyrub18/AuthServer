using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>
/// A connection's settings (ADR-0030), and the redirect URI to register at its provider. The kind and the issuer are fixed, and the
/// secret is never shown.
/// </summary>
public sealed class EditModel(
    ConnectionService connections, ITenantContext tenantContext, IOptions<AuthServerOptions> options,
    AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit)
    : ConnectionPageModel(signInManager, authenticators, audit)
{
    /// <summary>The <c>done</c> codes.</summary>
    internal const string Created = "created";

    private const string Saved = "saved";

    [BindProperty]
    public InputModel Input { get; set; } = new();

    /// <summary>A new client secret; empty to keep the stored one. Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a secret never works in a URL.
    public string? ClientSecret { get; set; }

    public ConnectionDetails Connection { get; private set; } = null!;

    public string RedirectUri { get; private set; } = string.Empty;

    public string? Notice { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, string? done, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();

        Input = InputModel.From(Connection);
        Notice = done switch
        {
            Created when !Connection.Enabled =>
                "Created. Register the redirect URI below at the provider, then enable it here.",
            Created => "Created. Nobody can sign in with it until the provider has the redirect URI below.",
            Saved => "Saved.",
            _ => null,
        };
        return Page();
    }

    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();
        if (!ModelState.IsValid)
            return Page();
        if (await PasswordRefusalAsync(AdministratorPassword.ConnectionUpdate) is { } refusal)
            return refusal;

        // Every field but the secret is on the form as stored: an empty one is refused, and an empty secret keeps the one stored.
        var result = await connections.UpdateAsync(
            id,
            new ConnectionChanges(
                Input.Name,
                Input.ClientId,
                string.IsNullOrWhiteSpace(ClientSecret) ? null : ClientSecret,
                TextLines.Split(Input.Domains),
                Input.CreateUsers,
                Input.Required,
                Input.TrustsSecondFactor,
                Input.Enabled),
            cancellationToken);
        if (result.Succeeded)
            return RedirectToPage(new { id, done = Saved });
        return result.Code == ConnectionService.NotFound.Code ? NotFound() : Refused(result.Errors);
    }

    private async Task<bool> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await connections.FindAsync(id, cancellationToken) is not { } connection)
            return false;

        Connection = connection;
        RedirectUri = UpstreamProvider.RedirectUri(HttpContext, tenantContext.Current!.Slug, options.Value.PublicOrigin, id);
        await LoadAsksCodeAsync();
        return true;
    }

    public sealed class InputModel : ConnectionRules
    {
        [Required]
        public string Name { get; set; } = string.Empty;

        [Required]
        [Display(Name = "Client id")]
        public string ClientId { get; set; } = string.Empty;

        public static InputModel From(ConnectionDetails connection) => new()
        {
            Name = connection.Name,
            ClientId = connection.ClientId,
            Domains = TextLines.Join(connection.Domains),
            CreateUsers = connection.CreateUsers,
            Required = connection.Required,
            TrustsSecondFactor = connection.TrustsSecondFactor,
            Enabled = connection.Enabled,
        };
    }
}
