using AuthServer.Core.Audit;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Email;

/// <summary>The template in effect for one message in one language.</summary>
/// <param name="Custom">Whether it's the tenant's own; else it's AuthServer's.</param>
/// <param name="UpdatedAt">When the tenant last saved it; null for AuthServer's.</param>
public sealed record EmailTemplateView(string Message, string Language, string Subject, string Body, bool Custom, DateTimeOffset? UpdatedAt);

public sealed record EmailTemplateSummary(string Message, string Language, DateTimeOffset UpdatedAt);

/// <summary>
/// A tenant's own email templates (ADR-0016), in the current tenant, for its administrators: the console and the admin API's
/// <c>admin.tenant.manage</c>. A template in a language the tenant doesn't enable is kept, unused.
/// </summary>
public sealed class EmailTemplateService(IEmailTemplateStore store, ITenantContext tenantContext, AuditService audit, TimeProvider timeProvider)
{
    /// <summary>The values of <c>tenant.email_template_changed</c>'s <c>action</c>: a contract, since products read events.</summary>
    public const string Saved = "saved";
    public const string Reset = "reset";

    public static readonly AdminError NotFound = new("email_template.not_found", "AuthServer has no such email, or doesn't ship that language.");

    /// <summary>Whether AuthServer has the message and ships the language.</summary>
    public static bool Exists(string? message, string? language) => EmailMessages.Exists(message) && Languages.IsShipped(language);

    /// <summary>The template in effect, the tenant's or AuthServer's; null when <see cref="Exists"/> isn't true.</summary>
    public async Task<EmailTemplateView?> GetAsync(string message, string language, CancellationToken cancellationToken = default)
    {
        if (!Exists(message, language))
            return null;

        if (await store.FindAsync(message, language, cancellationToken) is { } custom)
            return new EmailTemplateView(message, language, custom.Subject, custom.Body, Custom: true, custom.UpdatedAt);

        var (subject, body) = DefaultEmailTemplates.For(message, language);
        return new EmailTemplateView(message, language, subject, body, Custom: false, UpdatedAt: null);
    }

    /// <summary>AuthServer's own template, whatever the tenant saved.</summary>
    public static EmailTemplateView Default(string message, string language)
    {
        if (!Exists(message, language))
            throw new ArgumentOutOfRangeException(nameof(message));
        var (subject, body) = DefaultEmailTemplates.For(message, language);
        return new EmailTemplateView(message, language, subject, body, Custom: false, UpdatedAt: null);
    }

    /// <summary>The templates the tenant wrote.</summary>
    public async Task<IReadOnlyList<EmailTemplateSummary>> ListAsync(CancellationToken cancellationToken = default) =>
        [.. (await store.ListAsync(cancellationToken)).Select(template => new EmailTemplateSummary(template.Message, template.Language, template.UpdatedAt))];

    /// <summary>
    /// Saves the tenant's template, once <see cref="EmailTemplateRules"/> accept it. Line breaks are kept as <c>\n</c>, and the body
    /// loses its leading and trailing blank lines. Records <c>tenant.email_template_changed</c>, without the text.
    /// </summary>
    public async Task<AdminResult> SaveAsync(
        string message, string language, string? subject, string? body, CancellationToken cancellationToken = default)
    {
        if (!Exists(message, language))
            return AdminResult.Failure(NotFound);

        var trimmedSubject = subject?.Trim();
        var normalizedBody = body?.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n').Trim();
        var errors = EmailTemplateRules.Validate(message, trimmedSubject, normalizedBody);
        if (errors.Count > 0)
            return AdminResult.Failure(errors);

        await store.SaveAsync(message, language, trimmedSubject!, normalizedBody!, timeProvider.GetUtcNow(), cancellationToken);
        await RecordAsync(message, language, Saved);
        return AdminResult.Success();
    }

    /// <summary>Goes back to AuthServer's template. Nothing is recorded when the tenant had none.</summary>
    public async Task<AdminResult> ResetAsync(string message, string language, CancellationToken cancellationToken = default)
    {
        if (!Exists(message, language))
            return AdminResult.Failure(NotFound);

        if (await store.DeleteAsync(message, language, cancellationToken))
            await RecordAsync(message, language, Reset);
        return AdminResult.Success();
    }

    private Task RecordAsync(string message, string language, string action)
    {
        var tenant = tenantContext.Current ?? throw new InvalidOperationException("Templates belong to a tenant.");
        return audit.RecordAsync(new AuditRecord(AuditActions.TenantEmailTemplateChanged, AuditSubject.Tenant(tenant.Id),
            Data: new Dictionary<string, string> { ["message"] = message, ["language"] = language, ["action"] = action }));
    }
}
