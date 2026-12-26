using AuthServer.Core.Users;

namespace AuthServer.Core.Tenancy;

/// <summary>The tenant of the current request or operation, or none.</summary>
public interface ITenantContext
{
    /// <summary>The current tenant, or <see langword="null"/>: then tenant-owned data is out of reach.</summary>
    CurrentTenant? Current { get; }
}

/// <summary>What the rest of a request needs to know about its tenant.</summary>
public sealed record CurrentTenant(Guid Id, string Slug, string DisplayName, SignUpMode SignUp)
{
    public bool IsSystem => Slug == Tenant.SystemSlug;

    /// <inheritdoc cref="Tenant.Languages"/>
    public IReadOnlyList<string> Languages { get; init; } = [Localization.Languages.English];

    /// <inheritdoc cref="Tenant.DefaultLanguage"/>
    public string DefaultLanguage { get; init; } = Localization.Languages.English;

    /// <inheritdoc cref="Tenant.AccentColor"/>
    public string? AccentColor { get; init; }

    /// <inheritdoc cref="Tenant.EmailSenderName"/>
    public string? EmailSenderName { get; init; }

    /// <inheritdoc cref="Tenant.Mfa"/>
    public MfaPolicy Mfa { get; init; }

    /// <summary>Whether its users need a second factor to sign in (ADR-0021).</summary>
    public bool RequiresMfa => Mfa == MfaPolicy.Required;

    /// <inheritdoc cref="Tenant.PasswordMinLength"/>
    public int PasswordMinLength { get; init; } = PasswordRules.DefaultMinLength;

    /// <summary>The language of someone whose own is <paramref name="tag"/>: it when the tenant enables it, else the default.</summary>
    public string LanguageFor(string? tag) => Localization.Languages.Match(tag, Languages) ?? DefaultLanguage;

    public static CurrentTenant From(Tenant tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);
        return new(tenant.Id, tenant.Slug, tenant.DisplayName, tenant.SignUp)
        {
            Languages = [.. tenant.Languages],
            DefaultLanguage = tenant.DefaultLanguage,
            AccentColor = tenant.AccentColor,
            EmailSenderName = tenant.EmailSenderName,
            Mfa = tenant.Mfa,
            PasswordMinLength = tenant.PasswordMinLength,
        };
    }
}

/// <summary>
/// The scoped tenant context. The tenancy middleware sets it from the URL; code that runs outside a request
/// (startup, an embedding app's own jobs) sets it on its own scope before using tenant-owned services.
/// </summary>
public sealed class TenantContext : ITenantContext
{
    public CurrentTenant? Current { get; private set; }

    /// <summary>Sets the tenant once. Changing it within a scope would mix two tenants' rows in one unit of work.</summary>
    public void Use(CurrentTenant tenant)
    {
        ArgumentNullException.ThrowIfNull(tenant);

        if (Current is not null && Current.Id != tenant.Id)
            throw new InvalidOperationException("This scope already belongs to another tenant.");

        Current = tenant;
    }
}
