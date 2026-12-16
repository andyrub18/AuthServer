using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Email;

/// <summary>
/// Writes emails to the log instead of sending them, for local development without an SMTP server.
/// Emails carry confirmation and reset links, so this refuses to run outside Development.
/// </summary>
public sealed class LogEmailSender(ILogger<LogEmailSender> logger, IHostEnvironment environment) : IEmailSender
{
    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default)
    {
        if (!environment.IsDevelopment())
        {
            // The operator's mistake, not a passing outage: the caller logs only the exception's type (ADR-0013), so say it here.
            // No address: the message isn't logged outside Development.
            logger.LogError("No SMTP server is configured (AuthServer:Smtp:Host): emails can't be sent outside Development.");
            throw new InvalidOperationException(
                "No SMTP server is configured (AuthServer:Smtp:Host). Emails are only written to the log in Development.");
        }

        logger.LogInformation("Email to {To}: {Subject}{NewLine}{Body}", message.To, message.Subject, Environment.NewLine, message.TextBody);
        return Task.CompletedTask;
    }
}
