using System.Security.Cryptography;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;

namespace AuthServer.Core.Tenancy;

/// <summary>A tenant's own settings (ADR-0016, ADR-0021, ADR-0024), as its administrators see them.</summary>
/// <param name="Logo">Null when it has none.</param>
public sealed record TenantSettings(
    IReadOnlyList<string> Languages, string DefaultLanguage, string? AccentColor, string? EmailSenderName, TenantLogoInfo? Logo,
    MfaPolicy Mfa, int PasswordMinLength);

/// <summary>
/// A change to a tenant's settings. A null member stays as it is. An empty <paramref name="AccentColor"/> or
/// <paramref name="EmailSenderName"/> clears it, back to AuthServer's own.
/// </summary>
public sealed record TenantSettingsChange(
    IReadOnlyList<string>? Languages = null, string? DefaultLanguage = null, string? AccentColor = null, string? EmailSenderName = null,
    MfaPolicy? Mfa = null, int? PasswordMinLength = null);

/// <summary>
/// What a tenant's administrators change about their own tenant (ADR-0016): its languages, accent color, logo and email sender
/// name, whether its users need a second factor (ADR-0021) and how long their new passwords are (ADR-0024), in the current tenant,
/// whose events record it. Its display name stays the operators' (ADR-0007).
/// </summary>
public sealed class TenantSettingsService(
    ITenantStore tenants, ITenantLogoStore logos, ITenantContext tenantContext, AuditService audit, TimeProvider timeProvider)
{
    /// <summary>The member names of <c>tenant.settings_changed</c>'s <c>fields</c>: a contract, since products read events.</summary>
    public const string LanguagesField = "languages";
    public const string DefaultLanguageField = "default_language";
    public const string AccentColorField = "accent_color";
    public const string EmailSenderNameField = "email_sender_name";
    public const string LogoField = "logo";
    public const string MfaField = "mfa";
    public const string PasswordMinLengthField = "password_min_length";

    public async Task<TenantSettings> GetAsync(CancellationToken cancellationToken = default)
    {
        var tenant = await CurrentAsync(cancellationToken);
        return new TenantSettings(
            tenant.Languages, tenant.DefaultLanguage, tenant.AccentColor, tenant.EmailSenderName, await logos.FindInfoAsync(cancellationToken),
            tenant.Mfa, tenant.PasswordMinLength);
    }

    /// <summary>Changes the settings <paramref name="change"/> names, all or none, and records which changed.</summary>
    public async Task<AdminResult> UpdateAsync(TenantSettingsChange change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        var tenant = await CurrentAsync(cancellationToken);
        var errors = new List<string>();

        var languages = tenant.Languages;
        if (change.Languages is not null)
        {
            if (Localization.Languages.Normalize(change.Languages) is not { } normalized)
                errors.Add($"Each language is one of {string.Join(", ", Localization.Languages.Shipped)}.");
            else if (normalized.Count == 0)
                errors.Add("At least one language is enabled.");
            else
                languages = normalized;
        }

        var defaultLanguage = change.DefaultLanguage?.Trim() ?? tenant.DefaultLanguage;
        if (errors.Count == 0 && !languages.Contains(defaultLanguage, StringComparer.Ordinal))
            errors.Add("The default language is one of the enabled languages.");

        var accentColor = tenant.AccentColor;
        if (change.AccentColor is not null)
        {
            var trimmed = change.AccentColor.Trim();
            if (trimmed.Length == 0)
                accentColor = null;
            else if (!Branding.IsAccentColor(trimmed))
                errors.Add("An accent color is written #RRGGBB, as #2457c5.");
            else
                accentColor = trimmed.ToLowerInvariant();
        }

        var senderName = tenant.EmailSenderName;
        if (change.EmailSenderName is not null)
        {
            var trimmed = change.EmailSenderName.Trim();
            errors.AddRange(Branding.ValidateSenderName(trimmed));
            senderName = trimmed.Length == 0 ? null : trimmed;
        }

        var mfa = change.Mfa ?? tenant.Mfa;
        if (!Enum.IsDefined(mfa))
            errors.Add("Two-step sign-in is optional or required.");

        var passwordMinLength = change.PasswordMinLength ?? tenant.PasswordMinLength;
        if (passwordMinLength is < PasswordRules.LowestMinLength or > PasswordRules.HighestMinLength)
            errors.Add($"The shortest password is from {PasswordRules.LowestMinLength} to {PasswordRules.HighestMinLength} characters long.");

        if (errors.Count > 0)
            return AdminResult.Failure(errors);

        var fields = new List<string>();
        if (!languages.SequenceEqual(tenant.Languages, StringComparer.Ordinal))
            fields.Add(LanguagesField);
        if (defaultLanguage != tenant.DefaultLanguage)
            fields.Add(DefaultLanguageField);
        if (accentColor != tenant.AccentColor)
            fields.Add(AccentColorField);
        if (senderName != tenant.EmailSenderName)
            fields.Add(EmailSenderNameField);
        if (mfa != tenant.Mfa)
            fields.Add(MfaField);
        if (passwordMinLength != tenant.PasswordMinLength)
            fields.Add(PasswordMinLengthField);
        if (fields.Count == 0)
            return AdminResult.Success();

        tenant.Languages = languages;
        tenant.DefaultLanguage = defaultLanguage;
        tenant.AccentColor = accentColor;
        tenant.EmailSenderName = senderName;
        tenant.Mfa = mfa;
        tenant.PasswordMinLength = passwordMinLength;
        await tenants.UpdateSettingsAsync(tenant, cancellationToken);
        await RecordAsync(tenant.Id, fields);
        return AdminResult.Success();
    }

    /// <summary>
    /// Sets the logo: <paramref name="contentType"/> must be one of <see cref="Branding.LogoTypes"/>, and the content's first bytes
    /// must match it. The image isn't decoded.
    /// </summary>
    public async Task<AdminResult> SetLogoAsync(string? contentType, byte[] content, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(content);
        var type = contentType?.Split(';', 2)[0].Trim().ToLowerInvariant();
        var errors = new List<string>();

        if (type is "image/svg+xml")
            errors.Add("An SVG logo isn't accepted, since it can carry scripts: send a PNG, JPEG or WebP.");
        else if (type is null || !Branding.LogoTypes.Contains(type, StringComparer.Ordinal))
            errors.Add("A logo is a PNG, JPEG or WebP image (image/png, image/jpeg or image/webp).");
        else if (content.Length == 0)
            errors.Add("The logo is empty.");
        else if (content.Length > Branding.MaxLogoBytes)
            errors.Add($"A logo has at most {Branding.MaxLogoBytes / 1024} KB.");
        else if (Branding.LogoTypeOf(content) != type)
            errors.Add($"The file isn't a {type} image.");

        if (errors.Count > 0)
            return AdminResult.Failure(errors);

        var tenant = await CurrentAsync(cancellationToken);
        await logos.SaveAsync(type!, content, Convert.ToHexStringLower(SHA256.HashData(content)), timeProvider.GetUtcNow(), cancellationToken);
        await RecordAsync(tenant.Id, [LogoField]);
        return AdminResult.Success();
    }

    /// <summary>Removes the logo, if there is one.</summary>
    public async Task RemoveLogoAsync(CancellationToken cancellationToken = default)
    {
        var tenant = await CurrentAsync(cancellationToken);
        if (await logos.DeleteAsync(cancellationToken))
            await RecordAsync(tenant.Id, [LogoField]);
    }

    // Read again rather than taken from the request's tenant: the change applies to what's saved now.
    private async Task<Tenant> CurrentAsync(CancellationToken cancellationToken)
    {
        var current = tenantContext.Current
            ?? throw new InvalidOperationException("A tenant's settings are changed in that tenant: use it as the current tenant first.");
        return await tenants.FindAsync(current.Id, cancellationToken)
            ?? throw new InvalidOperationException($"Tenant {current.Id} no longer exists.");
    }

    private Task RecordAsync(Guid tenantId, IEnumerable<string> fields) =>
        audit.RecordAsync(new AuditRecord(AuditActions.TenantSettingsChanged, AuditSubject.Tenant(tenantId),
            Data: new Dictionary<string, string> { ["fields"] = string.Join(' ', fields) }));
}
