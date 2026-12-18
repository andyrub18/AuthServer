namespace AuthServer.Core.Email;

public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default);
}

public sealed record EmailMessage(string To, string Subject, string HtmlBody, string TextBody)
{
    /// <summary>
    /// The name the email comes from, with the server's own address: the tenant's email sender name (ADR-0016). Null for the
    /// server's own name. A sender that doesn't read it still sends the email.
    /// </summary>
    public string? SenderName { get; init; }

    /// <summary>
    /// The type's name alone: the address is personal, the bodies may hold a link's secret, and a tenant's subject may hold the
    /// recipient's name (ADR-0016). A sender that logs this logs none of them.
    /// </summary>
    public override string ToString() => nameof(EmailMessage);
}
