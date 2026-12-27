using System.Globalization;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;

namespace AuthServer.Core.Email;

/// <summary>
/// Who an email goes to: the address, and the names and language of the user it's for. The names go only to an address proven
/// to be theirs (<see cref="AddressProven"/>, ADR-0017).
/// </summary>
public sealed record EmailRecipient(string Address, string? FirstName, string? LastName, string? Language)
{
    /// <summary>The address. A copy made with <c>with</c> can't change it, so it can't carry a proven flag to another address.</summary>
    public string Address { get; } = Address;

    /// <summary>
    /// Whether the user proved the address is theirs, by using a link sent there. False unless one of the <c>For</c> methods
    /// says otherwise: whoever chose the names may not own the address, so an email there leaves them out.
    /// </summary>
    public bool AddressProven { get; private init; }

    /// <summary>The user, at their current address: proven once they confirmed it.</summary>
    public static EmailRecipient For(User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return new(user.Email ?? throw new InvalidOperationException("The user has no email address."), user.FirstName, user.LastName, user.Language)
        {
            AddressProven = user.EmailConfirmed,
        };
    }

    /// <summary>
    /// The user, at another address than their current one: a new one, or an old one. The caller says whether it's proven, as an
    /// old address the user had verified is.
    /// </summary>
    public static EmailRecipient For(User user, string address, bool addressProven)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(address);
        return new(address, user.FirstName, user.LastName, user.Language) { AddressProven = addressProven };
    }

    /// <summary>No address or name: they're personal.</summary>
    public override string ToString() => "EmailRecipient";
}

/// <summary>
/// Composes every email AuthServer sends (ADR-0016), in the current tenant's look: the tenant's template for the message in the
/// recipient's language, else AuthServer's, rendered by <see cref="EmailRenderer"/>, from the tenant's sender name.
/// </summary>
public sealed class EmailComposer(
    ITenantContext tenantContext, IEmailTemplateStore templates, ITenantLogoStore logos, ITenantPublicUrls publicUrls)
{
    /// <summary>The format of <c>{{changed_at}}</c>, the same in every language: ICU has no Creole formats.</summary>
    public const string DateFormat = "yyyy-MM-dd HH:mm 'UTC'";

    /// <summary>
    /// The tenant whose emails this composes: its scope's current tenant, whose templates, logo and look it reads. A caller that
    /// works in another tenant's scope than its request's checks it.
    /// </summary>
    public Guid TenantId => Tenant().Id;

    /// <summary>
    /// The email <paramref name="message"/> to <paramref name="recipient"/>, in their language when the tenant enables it, else the
    /// tenant's default: never the language of whoever sends it.
    /// </summary>
    /// <param name="link">The link, for a message with one.</param>
    /// <param name="linkLifetime">How long the link works, for <c>{{expires}}</c>.</param>
    /// <param name="changedAt">When a notice's change happened, for <c>{{changed_at}}</c>.</param>
    public async Task<EmailMessage> ComposeAsync(
        string message,
        EmailRecipient recipient,
        string? link = null,
        TimeSpan? linkLifetime = null,
        DateTimeOffset? changedAt = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(recipient);
        if (!EmailMessages.Exists(message))
            throw new ArgumentOutOfRangeException(nameof(message));
        if (EmailMessages.HasLink(message) != link is not null)
            throw new ArgumentException(EmailMessages.HasLink(message) ? "This email needs its link." : "This email has no link.", nameof(link));

        var tenant = Tenant();
        var language = tenant.LanguageFor(recipient.Language);
        var custom = await templates.FindAsync(message, language, cancellationToken);
        var (subject, body) = custom is null ? DefaultEmailTemplates.For(message, language) : (custom.Subject, custom.Body);

        // ADR-0017: the names only where the message offers them, to an address proven to be the recipient's. Elsewhere they're
        // empty, even in a template stored before that decision: never the names, nor the placeholder as written.
        var names = EmailMessages.OffersNames(message) && recipient.AddressProven;
        var rendered = EmailRenderer.Render(
            subject, body, Values(tenant, names ? recipient.FirstName : null, names ? recipient.LastName : null, language, linkLifetime, changedAt),
            link, await LookAsync(tenant, cancellationToken), language);
        return new EmailMessage(recipient.Address, rendered.Subject, rendered.HtmlBody, rendered.TextBody) { SenderName = tenant.EmailSenderName };
    }

    /// <summary>
    /// <paramref name="subject"/> and <paramref name="body"/> rendered as <paramref name="message"/> would be, with sample values,
    /// for the console's editor: names only where the message offers them, as for a proven address.
    /// </summary>
    public async Task<RenderedEmail> PreviewAsync(
        string message, string language, string subject, string body, string link, CancellationToken cancellationToken = default)
    {
        var tenant = Tenant();
        var names = EmailMessages.OffersNames(message);
        var values = Values(tenant, names ? "Alex" : null, names ? "Morgan" : null, language, TimeSpan.FromDays(1),
            new DateTimeOffset(2026, 1, 15, 9, 30, 0, TimeSpan.Zero));
        return EmailRenderer.Render(
            subject, body, values, EmailMessages.HasLink(message) ? link : null, await LookAsync(tenant, cancellationToken), language);
    }

    private CurrentTenant Tenant() =>
        tenantContext.Current ?? throw new InvalidOperationException("Emails are composed in a tenant: use it as the current tenant first.");

    private async Task<EmailLook> LookAsync(CurrentTenant tenant, CancellationToken cancellationToken)
    {
        var logo = await logos.FindInfoAsync(cancellationToken);
        var accent = tenant.AccentColor ?? Branding.DefaultAccentColor;
        return new EmailLook(tenant.DisplayName, logo is null ? null : publicUrls.Logo(tenant, logo), accent, Branding.AccentTextFor(accent));
    }

    private static Dictionary<string, string> Values(
        CurrentTenant tenant, string? firstName, string? lastName, string language, TimeSpan? linkLifetime, DateTimeOffset? changedAt)
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            [EmailPlaceholders.Tenant] = tenant.DisplayName,
            [EmailPlaceholders.FirstName] = firstName ?? string.Empty,
            [EmailPlaceholders.LastName] = lastName ?? string.Empty,
        };
        if (linkLifetime is { } lifetime)
            values[EmailPlaceholders.Expires] = Durations.Describe(lifetime, language);
        if (changedAt is { } at)
            values[EmailPlaceholders.ChangedAt] = at.UtcDateTime.ToString(DateFormat, CultureInfo.InvariantCulture);
        return values;
    }
}
