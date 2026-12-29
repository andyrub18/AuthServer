using System.ComponentModel.DataAnnotations;
using System.Globalization;
using AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>
/// A connection's settings (ADR-0030, ADR-0034, ADR-0035), and the addresses to register at its provider, or a test of its directory. The
/// kind, the issuer, the subject attribute, and a directory's base and type are fixed, and the secret is never shown.
/// </summary>
public sealed class EditModel(
    ConnectionService connections, ITenantContext tenantContext, IOptions<AuthServerOptions> options, IOptions<LdapSettings> ldapSettings,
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

    /// <summary>
    /// A new password of a directory's service account; empty to keep the stored one, which only goes where it was typed for (ADR-0036). Never
    /// shown again.
    /// </summary>
    [BindProperty, FromForm]
    public string? AccountPassword { get; set; }

    public ConnectionDetails Connection { get; private set; } = null!;

    /// <summary>The addresses that a directory's connection can have: those that the operator allows, and its own.</summary>
    public IReadOnlyList<string> Servers { get; private set; } = [];

    /// <summary>What the "Test" button found.</summary>
    public string? TestResult { get; private set; }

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
            Created when Connection.Ldap is not null && !Connection.Enabled => "Created. Test it below, then enable it here.",
            Created when Connection.Ldap is not null => "Created. Test it below.",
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

    /// <summary>
    /// Calls the directory as a sign-in does, with the settings that are stored (ADR-0035). It changes nothing, so it asks for no password.
    /// </summary>
    public async Task<IActionResult> OnPostTestAsync(Guid id, CancellationToken cancellationToken)
    {
        // The settings' fields aren't in this form: nothing to say about them.
        ModelState.Clear();
        if (!await LoadAsync(id, cancellationToken) || Connection.Ldap is not { } ldap)
            return NotFound();

        Input = InputModel.From(Connection);
        // Internal, so not a constructor parameter of this public class.
        var (step, code) = await HttpContext.RequestServices.GetRequiredService<LdapProvider>().TestAsync(Connection);
        var refusal = code is { } number ? string.Create(CultureInfo.InvariantCulture, $" (result code {number})") : string.Empty;
        TestResult = step switch
        {
            LdapStep.Done => "It works: the server's certificate, the service account and the base were accepted.",
            LdapStep.NotAllowed => "The server's operator no longer allows this directory (AuthServer:Connections:Directories), so it wasn't called.",
            LdapStep.Off => "The connection was deleted since this page was shown.",
            LdapStep.Secret => "The service account's password can't be read any more: type it again.",
            LdapStep.Certificate => $"The server's certificate was refused. It must name {ldap.Host}, be in date, and come from an authority below, " +
                "or from one that this system trusts when there are none.",
            LdapStep.Account => $"The directory refused the service account{refusal}. Check its name and its password.",
            LdapStep.AccountStopped => "The directory refused the service account too often. Type its password again, or wait.",
            LdapStep.Base => $"The directory refused to search the base{refusal}: there's no such place, or the service account can't read it.",
            _ => $"No answer from the server in time{refusal}, or not one of LDAP over TLS. Check its address and its port, and the firewalls on the way.",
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

        // One that was in the list when the page was shown, and no longer is. Never another in its place: the password typed was for that one.
        if (Connection.Ldap is not null && Input.Server is not { Length: > 0 })
            return Refused(["The server is required."]);
        if (Connection.Ldap is not null && !Servers.Contains(Input.Server))
            return Refused([$"{Input.Server} isn't one of the servers that this connection can have any more. Choose one in the list."]);

        // Every field but the secret is on the form as stored: an empty one is refused, and an empty secret keeps the one stored. A new
        // metadata document takes the place of the two fields it gives.
        var metadata = Saml is null || string.IsNullOrWhiteSpace(Input.Metadata) ? null : Input.Metadata;
        var typed = Saml is not null && metadata is null;
        var certificates = string.IsNullOrWhiteSpace(Input.Certificates) ? Array.Empty<string>() : [Input.Certificates];
        var changes = SamlSettings.Fill(
            new ConnectionChanges(
                Input.Name,
                HasClient ? Input.ClientId ?? string.Empty : null,
                !HasClient || string.IsNullOrWhiteSpace(ClientSecret) ? null : ClientSecret,
                TextLines.Split(Input.Domains),
                Input.CreateUsers,
                Input.Required,
                Input.TrustsSecondFactor,
                Input.Enabled,
                typed ? Input.SignInUrl ?? string.Empty : null,
                typed || Connection.Ldap is not null ? certificates : null,
                Ldap: Connection.Ldap is null ? null : LdapChanges(Connection.Ldap)),
            metadata, out var error);
        if (changes is null)
            return Refused([error!]);

        var result = await connections.UpdateAsync(id, changes, cancellationToken);
        if (result.Succeeded)
            return RedirectToPage(new { id, done = Saved });
        return result.Code == ConnectionService.NotFound.Code ? NotFound() : Refused(result.Errors);
    }

    /// <summary>OpenID Connect's client id and secret.</summary>
    public bool HasClient => Saml is null && Connection.Ldap is null;

    // The server as chosen in the list, which has its present one too: the operator may no longer allow that one.
    private LdapChanges LdapChanges(LdapServer current)
    {
        var chosen = ldapSettings.Value.AllowedFor(tenantContext.Current).FirstOrDefault(directory => directory.Address == Input.Server);
        return new LdapChanges(
            chosen?.Host ?? current.Host, chosen?.Port ?? current.Port, Input.AccountName ?? string.Empty,
            string.IsNullOrEmpty(AccountPassword) ? null : AccountPassword, Input.MaxWrongPasswords);
    }

    private async Task<bool> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await connections.FindAsync(id, cancellationToken) is not { } connection)
            return false;

        Connection = connection;
        var (slug, origin) = (tenantContext.Current!.Slug, options.Value.PublicOrigin);
        RedirectUri = UpstreamProvider.RedirectUri(HttpContext, slug, origin, id);
        if (connection.Kind is ConnectionKind.Saml)
            Saml = SamlAddresses.Of(HttpContext, slug, origin, id);
        if (connection.Ldap is { } ldap)
            Servers = [.. ldapSettings.Value.AllowedFor(tenantContext.Current).Select(directory => directory.Address).Prepend(AddressOf(ldap)).Distinct()];
        Certificates = [.. connection.Certificates.Select(ProviderCertificate.From)];
        EndingSoon = ConnectionCertificates.EndingSoon(connection, timeProvider.GetUtcNow());
        Input.HasSecondFactor = connection.Ldap is null;

        await LoadAsksCodeAsync();
        return true;
    }

    private static string AddressOf(LdapServer server) => string.Create(CultureInfo.InvariantCulture, $"{server.Host}:{server.Port}");

    public sealed class InputModel : ConnectionRules
    {
        [Required]
        public string Name { get; set; } = string.Empty;

        public string? ClientId { get; set; }

        /// <summary>For SAML alone, as the document.</summary>
        public string? SignInUrl { get; set; }

        /// <summary>For SAML and LDAP: as PEM, one after the other.</summary>
        public string? Certificates { get; set; }

        /// <summary>For LDAP alone, as the two fields after it: one of <see cref="EditModel.Servers"/>.</summary>
        public string? Server { get; set; }

        public string? AccountName { get; set; }

        public int? MaxWrongPasswords { get; set; }

        /// <summary>A new document, never the one that made the connection: that isn't kept.</summary>
        public string? Metadata { get; set; }

        public static InputModel From(ConnectionDetails connection) => new()
        {
            Name = connection.Name,
            ClientId = connection.ClientId,
            Server = connection.Ldap is { } server ? AddressOf(server) : null,
            AccountName = connection.ClientId,
            MaxWrongPasswords = connection.Ldap?.MaxWrongPasswords,
            SignInUrl = connection.SignInUrl,
            Certificates = TextLines.Join(connection.Certificates.Select(data => ProviderCertificate.From(data).ToPem())),
            Domains = TextLines.Join(connection.Domains),
            CreateUsers = connection.CreateUsers,
            Required = connection.Required,
            TrustsSecondFactor = connection.TrustsSecondFactor,
            Enabled = connection.Enabled,
            HasSecondFactor = connection.Ldap is null,
        };
    }
}
