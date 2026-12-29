using AuthServer.Core.Users;

namespace AuthServer.Core.Tenancy;

/// <summary>
/// A customer organization of a product: the boundary for users, clients, keys and settings.
/// It's reached at <c>/t/{Slug}</c>, which is also its issuer, so the slug never changes.
/// </summary>
public sealed class Tenant
{
    /// <summary>The operators' tenant. Its administrators manage the other tenants.</summary>
    public const string SystemSlug = "system";

    public Guid Id { get; set; } = Guid.CreateVersion7();

    public string Slug { get; set; } = string.Empty;

    public string DisplayName { get; set; } = string.Empty;

    public TenantStatus Status { get; set; } = TenantStatus.Active;

    public SignUpMode SignUp { get; set; } = SignUpMode.Closed;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>The languages its pages and emails use, from those AuthServer ships (ADR-0016). English alone at first.</summary>
    public List<string> Languages { get; set; } = [Localization.Languages.English];

    /// <summary>One of <see cref="Languages"/>: for whoever no other source places.</summary>
    public string DefaultLanguage { get; set; } = Localization.Languages.English;

    /// <summary><c>#RRGGBB</c>, or null for AuthServer's own.</summary>
    public string? AccentColor { get; set; }

    /// <summary>
    /// The name of its theme (ADR-0037), an operators' setting; null for the look of a tenant without one. The theme may be gone since:
    /// <see cref="Theming.ThemeCatalog.LookOf"/> says what its pages and emails look like.
    /// </summary>
    public string? Theme { get; set; }

    /// <summary>The name its emails come from, with the server's address; null for the server's own name.</summary>
    public string? EmailSenderName { get; set; }

    /// <summary>Whether all of its users need a second factor to sign in (ADR-0021). Optional by default. One user can need one alone (ADR-0028).</summary>
    public MfaPolicy Mfa { get; set; } = MfaPolicy.Optional;

    /// <summary>
    /// The fewest characters of a new password (ADR-0024), from <see cref="PasswordRules.LowestMinLength"/> to
    /// <see cref="PasswordRules.HighestMinLength"/>. Passwords set before a change keep working.
    /// </summary>
    public int PasswordMinLength { get; set; } = PasswordRules.DefaultMinLength;

    /// <summary>
    /// How long its sessions and tokens last, where it says so (ADR-0029). What counts, the server's settings included, is
    /// <see cref="Tenancy.Lifetimes.InEffect"/>'s to say.
    /// </summary>
    public TenantLifetimes Lifetimes { get; set; } = new();

    public bool IsSystem => Slug == SystemSlug;
}

public enum TenantStatus
{
    Active,

    /// <summary>Nobody can sign in, and its URLs answer 404.</summary>
    Suspended,
}

/// <summary>A tenant's requirement of a second factor (ADR-0021).</summary>
public enum MfaPolicy
{
    /// <summary>Each user chooses to add an authenticator app or not, unless they have a requirement of their own (ADR-0028). The default.</summary>
    Optional,

    /// <summary>
    /// No session opens without a second factor: a user without one sets one up at sign-in. Sessions and refresh tokens from a
    /// sign-in without one are refused.
    /// </summary>
    Required,
}

public enum SignUpMode
{
    /// <summary>Accounts come from administrators (and, later, invitations and upstream providers). The default.</summary>
    Closed,

    /// <summary>Anyone can create an account, after confirming their email.</summary>
    Open,
}
