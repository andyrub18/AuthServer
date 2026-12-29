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
/// A connection's settings (ADR-0030, ADR-0034), and the addresses to register at its provider. The kind, the issuer and the subject
/// attribute are fixed, and the secret is never shown.
/// </summary>
public sealed class EditModel(
    ConnectionService connections, ITenantContext tenantContext, IOptions<AuthServerOptions> options,
    AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit, TimeProvider timeProvider)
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

    /// <summary>What to register at a SAML provider; null for the other kinds, which have <see cref="RedirectUri"/>.</summary>
    internal SamlAddresses? Saml { get; private set; }

    public IReadOnlyList<ProviderCertificate> Certificates { get; private set; } = [];

    /// <summary>The day the last certificate ends, when it's near or past.</summary>
    public string? EndingSoon { get; private set; }

    public string? Notice { get; private set; }

    public async Task<IActionResult> OnGetAsync(Guid id, string? done, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();

        Input = InputModel.From(Connection);
        Notice = done switch
        {
            Created when Saml is not null && !Connection.Enabled =>
                "Created. Register the entity id and the answer address below at the provider, then enable it here.",
            Created when Saml is not null => "Created. Nobody can sign in with it until the provider has the two addresses below.",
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

        // Every field but the secret is on the form as stored: an empty one is refused, and an empty secret keeps the one stored. A new
        // metadata document takes the place of the two fields it gives.
        var metadata = Saml is null || string.IsNullOrWhiteSpace(Input.Metadata) ? null : Input.Metadata;
        var typed = Saml is not null && metadata is null;
        var changes = SamlSettings.Fill(
            new ConnectionChanges(
                Input.Name,
                Saml is null ? Input.ClientId ?? string.Empty : null,
                Saml is not null || string.IsNullOrWhiteSpace(ClientSecret) ? null : ClientSecret,
                TextLines.Split(Input.Domains),
                Input.CreateUsers,
                Input.Required,
                Input.TrustsSecondFactor,
                Input.Enabled,
                typed ? Input.SignInUrl ?? string.Empty : null,
                !typed ? null : string.IsNullOrWhiteSpace(Input.Certificates) ? [] : [Input.Certificates]),
            metadata, out var error);
        if (changes is null)
            return Refused([error!]);

        var result = await connections.UpdateAsync(id, changes, cancellationToken);
        if (result.Succeeded)
            return RedirectToPage(new { id, done = Saved });
        return result.Code == ConnectionService.NotFound.Code ? NotFound() : Refused(result.Errors);
    }

    private async Task<bool> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await connections.FindAsync(id, cancellationToken) is not { } connection)
            return false;

        Connection = connection;
        var (slug, origin) = (tenantContext.Current!.Slug, options.Value.PublicOrigin);
        RedirectUri = UpstreamProvider.RedirectUri(HttpContext, slug, origin, id);
        if (connection.Kind is ConnectionKind.Saml)
        {
            Saml = SamlAddresses.Of(HttpContext, slug, origin, id);
            Certificates = [.. connection.Certificates.Select(ProviderCertificate.From)];
            EndingSoon = ConnectionCertificates.EndingSoon(connection, timeProvider.GetUtcNow());
        }

        await LoadAsksCodeAsync();
        return true;
    }

    public sealed class InputModel : ConnectionRules
    {
        [Required]
        public string Name { get; set; } = string.Empty;

        public string? ClientId { get; set; }

        /// <summary>For SAML alone, as the two fields after it.</summary>
        public string? SignInUrl { get; set; }

        /// <summary>As PEM, one after the other.</summary>
        public string? Certificates { get; set; }

        /// <summary>A new document, never the one that made the connection: that isn't kept.</summary>
        public string? Metadata { get; set; }

        public static InputModel From(ConnectionDetails connection) => new()
        {
            Name = connection.Name,
            ClientId = connection.ClientId,
            SignInUrl = connection.SignInUrl,
            Certificates = TextLines.Join(connection.Certificates.Select(data => ProviderCertificate.From(data).ToPem())),
            Domains = TextLines.Join(connection.Domains),
            CreateUsers = connection.CreateUsers,
            Required = connection.Required,
            TrustsSecondFactor = connection.TrustsSecondFactor,
            Enabled = connection.Enabled,
        };
    }
}
