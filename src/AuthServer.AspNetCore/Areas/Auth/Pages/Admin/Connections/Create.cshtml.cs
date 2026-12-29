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
/// Creates a connection to an identity provider (ADR-0030, ADR-0034) or a directory (ADR-0035). It starts disabled unless the form says otherwise: the provider only
/// accepts it once it has the addresses that the next page shows.
/// </summary>
public sealed class CreateModel(
    ConnectionService connections, ITenantContext tenantContext, IOptions<LdapSettings> ldapSettings,
    AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit)
    : ConnectionPageModel(signInManager, authenticators, audit)
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    /// <summary>The provider's client secret. Never shown again.</summary>
    [BindProperty, FromForm] // The form only: a secret never works in a URL.
    public string? ClientSecret { get; set; }

    /// <summary>A directory's service account's. Never shown again.</summary>
    [BindProperty, FromForm]
    public string? AccountPassword { get; set; }

    /// <summary>The directories that the operator lets this tenant call. Without one, LDAP isn't offered.</summary>
    public IReadOnlyList<AllowedDirectory> Directories { get; } = ldapSettings.Value.AllowedFor(tenantContext.Current);

    public IEnumerable<ConnectionKind> Kinds => Enum.GetValues<ConnectionKind>().Where(kind => kind is not ConnectionKind.Ldap || Directories.Count > 0);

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
                NullIfEmpty(Input.SubjectAttribute),
                Ldap()),
            NullIfEmpty(Input.Metadata), out var error);
        if (input is null)
            return Refused([error!]);

        var result = await connections.CreateAsync(input, cancellationToken);
        return result.Succeeded
            ? RedirectToPage("./Edit", new { id = result.Value!.Id, done = EditModel.Created })
            : Refused(result.Errors);
    }

    // Null when the form's part about directories was left alone, as the kinds that have none must leave it.
    private LdapInput? Ldap()
    {
        var server = Directories.FirstOrDefault(directory => directory.Address == Input.Server);
        var (account, baseDn) = (NullIfEmpty(Input.AccountName), NullIfEmpty(Input.BaseDn));
        return Input.Kind is ConnectionKind.Ldap || server is not null || (account ?? AccountPassword ?? baseDn) is not null
            ? new LdapInput(server?.Host, account, AccountPassword, baseDn, Input.DirectoryType, server?.Port ?? LdapSettings.DefaultPort, Input.MaxWrongPasswords)
            : null;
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

        /// <summary>One or more, as PEM or base64: for SAML, and for LDAP when the system doesn't trust the directory's authority.</summary>
        public string? Certificates { get; set; }

        public string? SubjectAttribute { get; set; }

        /// <summary>For LDAP alone, as the fields after it: one of <see cref="CreateModel.Directories"/>, by its address.</summary>
        public string? Server { get; set; }

        public string? AccountName { get; set; }

        public string? BaseDn { get; set; }

        public LdapDirectoryType? DirectoryType { get; set; } = LdapDirectoryType.ActiveDirectory;

        public int MaxWrongPasswords { get; set; } = LdapSettings.DefaultMaxWrongPasswords;
    }
}
