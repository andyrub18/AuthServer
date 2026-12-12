using AuthServer.Core.Email;

namespace AuthServer.AspNetCore;

/// <summary>Settings read from the <c>AuthServer</c> configuration section.</summary>
public sealed class AuthServerOptions
{
    public const string SectionName = "AuthServer";

    public TimeSpan AccessTokenLifetime { get; set; } = TimeSpan.FromHours(1);

    public TimeSpan RefreshTokenLifetime { get; set; } = TimeSpan.FromDays(14);

    /// <summary>How long a sign-in session lasts without activity.</summary>
    public TimeSpan SessionLifetime { get; set; } = TimeSpan.FromHours(8);

    public CredentialsOptions Credentials { get; set; } = new();

    public BootstrapAdminOptions Bootstrap { get; set; } = new();

    public SmtpOptions Smtp { get; set; } = new();
}

/// <summary>The keys that sign and encrypt tokens.</summary>
public sealed class CredentialsOptions
{
    public CredentialsMode Mode { get; set; } = CredentialsMode.Certificates;

    public CertificateOptions? Signing { get; set; }

    public CertificateOptions? Encryption { get; set; }
}

public enum CredentialsMode
{
    /// <summary>PFX files from <see cref="CredentialsOptions.Signing"/> and <see cref="CredentialsOptions.Encryption"/>. Required in production.</summary>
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
/// The first administrator, created at startup when the server has none (like Keycloak's bootstrap admin).
/// Remove it from configuration once a real administrator exists.
/// </summary>
public sealed class BootstrapAdminOptions
{
    public string? Email { get; set; }

    public string? Password { get; set; }
}
