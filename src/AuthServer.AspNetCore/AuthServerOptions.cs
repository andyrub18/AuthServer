using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;

namespace AuthServer.AspNetCore;

/// <summary>Settings read from the <c>AuthServer</c> configuration section.</summary>
public sealed class AuthServerOptions
{
    public const string SectionName = "AuthServer";

    // The five lifetimes a tenant can set for itself (ADR-0029). These count for those that don't, and must fit together.

    /// <summary>How long an access token lasts, a user's or a service client's. From 5 minutes to 1 day.</summary>
    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long a refresh token lasts without being used: each use gives a new one. From 5 minutes to 90 days.</summary>
    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>
    /// How long an app can go on with refresh tokens, from the user's sign-in, before they must sign in again. From 5 minutes to 365 days.
    /// </summary>
    public TimeSpan RefreshTokenMaxLifetime { get; set; } = TimeSpan.FromDays(90);

    /// <summary>How long a session lasts without being used. From 5 minutes to 30 days.</summary>
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(8);

    /// <summary>How long a session lasts at most, from its sign-in, however much it's used. From 5 minutes to 30 days.</summary>
    public TimeSpan SessionMaxLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>How long an email confirmation link works, and registration's link, which also sets the password (ADR-0019).</summary>
    public TimeSpan EmailVerificationLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>How long an invitation link works, unless the admin API asks for another lifetime.</summary>
    public TimeSpan InvitationLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How long a link to set a new password works, unless the admin API asks for another lifetime. Links asked for with "forgot
    /// password" work this long, whatever their purpose.
    /// </summary>
    public TimeSpan PasswordResetLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long a link that changes a user's email address works (ADR-0014).</summary>
    public TimeSpan EmailChangeLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>
    /// The shortest time between two links of one kind that users ask for themselves: "forgot password", a new confirmation link
    /// from the sign-in page, an email change (ADR-0014). Zero turns it off; at most 1 day.
    /// </summary>
    public TimeSpan LinkRequestInterval { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How long every tenant's audit events are kept (ADR-0006): older ones are deleted, every hour. From 1 day to 36,500 days (100
    /// years).
    /// </summary>
    public TimeSpan AuditRetention { get; set; } = AuditSettings.DefaultRetention;

    /// <summary>
    /// The server's public address, such as <c>https://id.example.com</c> (with the host app's path base, if any). Emailed links are
    /// built from it, so a forged <c>Host</c> header can't send someone a link to another site. Required outside Development; there,
    /// unset means the request's own address.
    /// </summary>
    public Uri? PublicOrigin { get; set; }

    public PasskeyOptions Passkeys { get; set; } = new();

    /// <summary>Limits per client address, typed email address and service client (ADR-0023).</summary>
    public RateLimitOptions RateLimits { get; set; } = new();

    /// <summary>Tenants' connections to their own identity providers (ADR-0030).</summary>
    public ConnectionOptions Connections { get; set; } = new();

    public CredentialsOptions Credentials { get; set; } = new();

    public BootstrapAdminOptions Bootstrap { get; set; } = new();

    public SeedOptions Seed { get; set; } = new();

    public SmtpOptions Smtp { get; set; } = new();
}

/// <summary>Passkeys (ADR-0026). They are off on a server reached through an IP address, which no passkey can belong to.</summary>
public sealed class PasskeyOptions
{
    /// <summary>
    /// The domain passkeys are made for: the host of <see cref="AuthServerOptions.PublicOrigin"/>, which is the default, or a parent
    /// domain of it, for a server that may move to another host under it. Changing it, or that host, loses every passkey.
    /// </summary>
    public string? Domain { get; set; }
}

/// <summary>Calls to tenants' own identity providers (ADR-0030) and directories (ADR-0035).</summary>
public sealed class ConnectionOptions
{
    /// <summary>
    /// Lets the server call a provider at a private or local address, for one that runs on the operator's own network. Never on a server
    /// whose tenants' administrators aren't trusted with that network: they choose the addresses it calls.
    /// </summary>
    public bool AllowPrivateNetworks { get; set; }

    /// <summary>
    /// The directories that the server calls with LDAP, each for one tenant, wherever they are: no other, whatever
    /// <see cref="AllowPrivateNetworks"/> says. None at first, and the console then doesn't offer LDAP.
    /// </summary>
    public List<DirectoryOptions> Directories { get; set; } = [];

    /// <summary>What's wrong with them; null when nothing is.</summary>
    internal string? Problem()
    {
        for (var index = 0; index < Directories.Count; index++)
        {
            var directory = Directories[index];
            if (!TenantService.IsSlug(directory.Tenant) || Uri.CheckHostName(directory.Host) is UriHostNameType.Unknown
                || directory.Host.Length > ConnectionService.MaxHostLength || directory.Port is < 1 or > 65535)
                return $"AuthServer:Connections:Directories:{index} needs a Tenant (its slug), a Host (a name or an IP address, without 'ldaps://') " +
                    "and a Port from 1 to 65535, which is 636 when it's left out.";
        }

        return null;
    }
}

/// <summary>A directory that one tenant's LDAP connections may call (ADR-0035).</summary>
public sealed class DirectoryOptions
{
    /// <summary>The tenant's slug.</summary>
    public string Tenant { get; set; } = string.Empty;

    /// <summary>As its certificate names it.</summary>
    public string Host { get; set; } = string.Empty;

    public int Port { get; set; } = LdapSettings.DefaultPort;
}

/// <summary>
/// The key that encrypts what only the server reads (authorization codes, refresh tokens). Each tenant signs its tokens
/// with its own keys, kept in the database and protected with ASP.NET Core Data Protection (ADR-0001).
/// </summary>
public sealed class CredentialsOptions
{
    public CredentialsMode Mode { get; set; } = CredentialsMode.Certificates;

    public CertificateOptions? Encryption { get; set; }
}

public enum CredentialsMode
{
    /// <summary>A PFX file from <see cref="CredentialsOptions.Encryption"/>. Required in production.</summary>
    Certificates,

    /// <summary>Self-signed certificates kept in the current user's certificate store. Local development only.</summary>
    Development,

    /// <summary>In-memory keys that disappear on restart, invalidating every token. Tests only.</summary>
    Ephemeral,
}

public sealed class CertificateOptions
{
    public string Path { get; set; } = string.Empty;

    public string? Password { get; set; }
}

/// <summary>
/// The first operator: an administrator of the system tenant, created at startup when it has none (like Keycloak's
/// bootstrap admin). Remove it from configuration once a real operator exists.
/// </summary>
public sealed class BootstrapAdminOptions
{
    public string? Email { get; set; }

    public string? Password { get; set; }
}

/// <summary>
/// A seed file applied at startup (ADR-0009): it creates the tenants, API scopes, clients and users it lists that don't exist yet, and
/// leaves the others as they are. Its secrets and passwords name environment variables (<c>${NAME}</c>).
/// </summary>
public sealed class SeedOptions
{
    /// <summary>The file's path, absolute or relative to the content root. Unset: nothing is seeded.</summary>
    public string? Path { get; set; }
}
