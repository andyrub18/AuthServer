namespace AuthServer.Core.Email;

public interface IEmailSender
{
    Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default);
}

public sealed record EmailMessage(string To, string Subject, string HtmlBody, string TextBody)
{
    /// <summary>The subject alone: the address is personal, and the bodies may hold a link's secret. A sender that logs this logs neither.</summary>
    public override string ToString() => $"EmailMessage {{ Subject = {Subject} }}";
}
