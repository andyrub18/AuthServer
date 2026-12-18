using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Email;

/// <summary>
/// A tenant's own subject and body for one message in one language (ADR-0016), in place of AuthServer's default. Plain text with
/// placeholders: AuthServer makes the HTML.
/// </summary>
public sealed class EmailTemplate : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    /// <summary>One of <see cref="EmailMessages.All"/>.</summary>
    public string Message { get; set; } = string.Empty;

    /// <summary>One of the shipped languages.</summary>
    public string Language { get; set; } = string.Empty;

    public string Subject { get; set; } = string.Empty;

    public string Body { get; set; } = string.Empty;

    public DateTimeOffset UpdatedAt { get; set; }
}

/// <summary>The current tenant's own templates.</summary>
public interface IEmailTemplateStore
{
    Task<EmailTemplate?> FindAsync(string message, string language, CancellationToken cancellationToken = default);

    /// <summary>Every template the tenant wrote, by message then language.</summary>
    Task<IReadOnlyList<EmailTemplate>> ListAsync(CancellationToken cancellationToken = default);

    /// <summary>Saves the template, replacing the tenant's earlier one for that message and language.</summary>
    Task SaveAsync(
        string message, string language, string subject, string body, DateTimeOffset updatedAt, CancellationToken cancellationToken = default);

    /// <summary>False when the tenant had none.</summary>
    Task<bool> DeleteAsync(string message, string language, CancellationToken cancellationToken = default);
}
