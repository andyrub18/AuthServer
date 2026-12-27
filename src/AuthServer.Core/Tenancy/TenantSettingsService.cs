using System.Globalization;
using System.Security.Cryptography;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.Tenancy;

/// <summary>A tenant's own settings (ADR-0016, ADR-0021, ADR-0024, ADR-0029), as its administrators see them.</summary>
/// <param name="Logo">Null when it has none.</param>
public sealed record TenantSettings(
    IReadOnlyList<string> Languages, string DefaultLanguage, string? AccentColor, string? EmailSenderName, TenantLogoInfo? Logo,
    MfaPolicy Mfa, int PasswordMinLength, TenantLifetimes Lifetimes);

/// <summary>
/// A change to a tenant's settings. A null member stays as it is. An empty <paramref name="AccentColor"/> or
/// <paramref name="EmailSenderName"/> clears it, back to AuthServer's own.
/// </summary>
/// <param name="Lifetimes">
/// Gives the lifetimes from those stored (ADR-0029), so a change to one leaves the others: <c>own => own with { … }</c>. A null
/// lifetime goes back to the server's.
/// </param>
public sealed record TenantSettingsChange(
    IReadOnlyList<string>? Languages = null, string? DefaultLanguage = null, string? AccentColor = null, string? EmailSenderName = null,
    MfaPolicy? Mfa = null, int? PasswordMinLength = null, Func<TenantLifetimes, TenantLifetimes>? Lifetimes = null);

/// <summary>
/// What a tenant's administrators change about their own tenant (ADR-0016): its languages, accent color, logo and email sender
/// name, whether its users need a second factor (ADR-0021), how long their new passwords are (ADR-0024) and how long their sessions
/// and tokens last (ADR-0029), in the current tenant, whose events record it. Its display name stays the operators' (ADR-0007).
/// </summary>
public sealed class TenantSettingsService(
    ITenantStore tenants, ITenantLogoStore logos, ITenantContext tenantContext, AuditService audit, TimeProvider timeProvider,
    IOptions<LifetimeSettings> serverLifetimes)
{
    /// <summary>The member names of <c>tenant.settings_changed</c>'s <c>fields</c>: a contract, since products read events.</summary>
    public const string LanguagesField = "languages";
    public const string DefaultLanguageField = "default_language";
    public const string AccentColorField = "accent_color";
    public const string EmailSenderNameField = "email_sender_name";
    public const string LogoField = "logo";
    public const string MfaField = "mfa";
    public const string PasswordMinLengthField = "password_min_length";
    public const string SessionIdleField = "session_idle";
    public const string SessionMaxField = "session_max";
    public const string AccessTokenField = "access_token";
    public const string RefreshTokenIdleField = "refresh_token_idle";
    public const string RefreshTokenMaxField = "refresh_token_max";

    /// <summary>What the event says a lifetime now is when it follows the server's; otherwise it's in seconds.</summary>
    public const string ServerLifetime = "default";

    private static readonly LifetimeNames Names = new(
        "a session's unused limit", "a session's maximum", "an access token's lifetime", "a refresh token's unused limit", "a refresh token's maximum");

    public async Task<TenantSettings> GetAsync(CancellationToken cancellationToken = default)
    {
        var tenant = await CurrentAsync(cancellationToken);
        return new TenantSettings(
            tenant.Languages, tenant.DefaultLanguage, tenant.AccentColor, tenant.EmailSenderName, await logos.FindInfoAsync(cancellationToken),
            tenant.Mfa, tenant.PasswordMinLength, tenant.Lifetimes);
    }

    /// <summary>
    /// Changes the settings <paramref name="change"/> names, all or none, and records which changed. It's checked and compared with the
    /// settings saved now, and no other change comes between: one that names a single setting never puts back what another just changed.
    /// </summary>
    public async Task<AdminResult> UpdateAsync(TenantSettingsChange change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        var tenantId = CurrentId();

        var applied = Applied.Nothing;
        await tenants.ChangeSettingsAsync(tenantId, tenant =>
        {
            applied = Apply(change, tenant);
            return applied.Fields.Count > 0;
        }, cancellationToken);

        if (applied.Fields.Count > 0)
            await RecordAsync(tenantId, applied.Fields, applied.Lifetimes);
        return applied.Result;
    }

    // Puts the change on the tenant, unless something in it is refused or it changes nothing: Fields is then empty.
    private Applied Apply(TenantSettingsChange change, Tenant tenant)
    {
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

        // Only when one changes: should the server's settings no longer fit the tenant's, its other settings can still be saved.
        var lifetimes = change.Lifetimes?.Invoke(tenant.Lifetimes) ?? tenant.Lifetimes;
        if (lifetimes != tenant.Lifetimes)
            errors.AddRange(Lifetimes.Of(lifetimes, serverLifetimes.Value).Validate(Names));

        if (errors.Count > 0)
            return new Applied(AdminResult.Failure(errors), [], []);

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
        var changedLifetimes = ChangedLifetimes(tenant.Lifetimes, lifetimes);
        fields.AddRange(changedLifetimes.Keys);
        if (fields.Count == 0)
            return Applied.Nothing;

        tenant.Languages = languages;
        tenant.DefaultLanguage = defaultLanguage;
        tenant.AccentColor = accentColor;
        tenant.EmailSenderName = senderName;
        tenant.Mfa = mfa;
        tenant.PasswordMinLength = passwordMinLength;
        tenant.Lifetimes = lifetimes;
        return new Applied(AdminResult.Success(), fields, changedLifetimes);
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
        var id = CurrentId();
        return await tenants.FindAsync(id, cancellationToken) ?? throw new InvalidOperationException($"Tenant {id} no longer exists.");
    }

    private Guid CurrentId() => tenantContext.Current?.Id
        ?? throw new InvalidOperationException("A tenant's settings are changed in that tenant: use it as the current tenant first.");

    // Each lifetime that changes, by its field, with what it becomes: an auditor must be able to tell when a limit was loosened (ADR-0029).
    private static Dictionary<string, string> ChangedLifetimes(TenantLifetimes before, TenantLifetimes after)
    {
        var changed = new Dictionary<string, string>();
        Compare(SessionIdleField, before.SessionIdle, after.SessionIdle);
        Compare(SessionMaxField, before.SessionMax, after.SessionMax);
        Compare(AccessTokenField, before.AccessToken, after.AccessToken);
        Compare(RefreshTokenIdleField, before.RefreshTokenIdle, after.RefreshTokenIdle);
        Compare(RefreshTokenMaxField, before.RefreshTokenMax, after.RefreshTokenMax);
        return changed;

        void Compare(string field, TimeSpan? was, TimeSpan? becomes)
        {
            if (was != becomes)
                changed[field] = becomes is { } value ? ((long)value.TotalSeconds).ToString(CultureInfo.InvariantCulture) : ServerLifetime;
        }
    }

    private Task RecordAsync(Guid tenantId, IEnumerable<string> fields, IEnumerable<KeyValuePair<string, string>>? values = null) =>
        audit.RecordAsync(new AuditRecord(AuditActions.TenantSettingsChanged, AuditSubject.Tenant(tenantId),
            Data: new Dictionary<string, string>(values ?? []) { ["fields"] = string.Join(' ', fields) }));

    /// <param name="Fields">The settings that change, to save and to record. None when the change is refused, or changes nothing.</param>
    /// <param name="Lifetimes">The lifetimes among them, with what each becomes.</param>
    private sealed record Applied(AdminResult Result, List<string> Fields, Dictionary<string, string> Lifetimes)
    {
        public static Applied Nothing => new(AdminResult.Success(), [], []);
    }
}
