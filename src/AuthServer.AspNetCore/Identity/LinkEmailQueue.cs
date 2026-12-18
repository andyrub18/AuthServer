using System.Threading.Channels;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// A link email whose link was issued during a request, waiting to be composed and sent after the request answered (ADR-0014,
/// ADR-0016). Its <see cref="ToString"/> names the user and the purpose alone: the recipient holds the address, and the link
/// its secret.
/// </summary>
/// <param name="Message">The email's message code (<see cref="EmailMessages"/>).</param>
internal sealed record QueuedLinkEmail(
    CurrentTenant Tenant, Guid UserId, ActionPurpose Purpose, string Secret, string Message, EmailRecipient Recipient, string Link,
    TimeSpan Lifetime)
{
    public override string ToString() => $"QueuedLinkEmail {{ UserId = {UserId}, Purpose = {Purpose} }}";
}

/// <summary>
/// The emails of "forgot password", sent in the background so the page's answer takes as long for every address (ADR-0014).
/// In memory: emails still queued when the server stops are lost, and the user asks again.
/// </summary>
internal sealed class LinkEmailQueue
{
    /// <summary>How many emails can wait. A request that finds the queue full deletes its link.</summary>
    public const int Capacity = 1000;

    private readonly Channel<QueuedLinkEmail> _channel = Channel.CreateBounded<QueuedLinkEmail>(
        new BoundedChannelOptions(Capacity) { SingleReader = true, FullMode = BoundedChannelFullMode.Wait });

    /// <summary>False when the queue is full, or the server is stopping.</summary>
    public bool TryEnqueue(QueuedLinkEmail email) => _channel.Writer.TryWrite(email);

    public ChannelReader<QueuedLinkEmail> Reader => _channel.Reader;

    /// <summary>Takes no more emails: what's queued is still sent.</summary>
    public void Complete() => _channel.Writer.TryComplete();
}

/// <summary>
/// Composes and sends <see cref="LinkEmailQueue"/>'s emails one at a time, each in a DI scope of its own set to the email's tenant,
/// through the server's <see cref="IEmailSender"/>. A failure is logged as ADR-0013 says, and its link deleted. When the server stops, it sends what's
/// queued for as long as the host's shutdown timeout allows.
/// </summary>
internal sealed partial class LinkEmailSender(LinkEmailQueue queue, IServiceScopeFactory scopes, ILogger<LinkEmailSender> logger) : IHostedService
{
    private readonly CancellationTokenSource _abort = new();
    private Task? _running;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _running = Task.Run(() => RunAsync(_abort.Token), CancellationToken.None);
        return Task.CompletedTask;
    }

    public async Task StopAsync(CancellationToken cancellationToken)
    {
        queue.Complete();
        if (Interlocked.Exchange(ref _running, null) is not { } running)
            return;

        // The host's shutdown timeout ends the sending, an email in flight included.
        await using (cancellationToken.Register(_abort.Cancel))
            await running;
        _abort.Dispose();
    }

    private async Task RunAsync(CancellationToken abort)
    {
        try
        {
            await foreach (var email in queue.Reader.ReadAllAsync(abort))
                await SendAsync(email, abort);
        }
        catch (OperationCanceledException) when (abort.IsCancellationRequested)
        {
            // Stopping: what's still queued is lost, and the users ask again.
        }
    }

    // Never throws, its scope's disposal included: one email that fails mustn't stop the others.
    private async Task SendAsync(QueuedLinkEmail email, CancellationToken abort)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();

            // The tenant first, as in the request that queued the email: the composer (its templates and look), the sender (an
            // embedding app's own included) and the link's row, under row-level security, see that tenant.
            scope.ServiceProvider.GetRequiredService<TenantContext>().Use(email.Tenant);
            try
            {
                var message = await scope.ServiceProvider.GetRequiredService<EmailComposer>()
                    .ComposeAsync(email.Message, email.Recipient, email.Link, email.Lifetime, cancellationToken: abort);
                await scope.ServiceProvider.GetRequiredService<IEmailSender>().SendAsync(message, abort);
                return;
            }
            catch (OperationCanceledException) when (abort.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception exception)
            {
                // ADR-0013: the exception's type alone, since a mail server's answer quotes the address.
                ActionEmail.LinkNotSent(logger, email.Purpose, email.UserId, ActionEmail.ErrorOf(exception));
            }

            await scope.ServiceProvider.GetRequiredService<ActionTokenService>().DiscardAsync(email.Secret, CancellationToken.None);
        }
        catch (OperationCanceledException) when (abort.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            LinkEmailFailed(logger, email.Purpose, email.UserId, ActionEmail.ErrorOf(exception));
        }
    }

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "Handling the {Purpose} link email for user {UserId} failed ({Error}): an unsent link may stay until it expires.")]
    private static partial void LinkEmailFailed(ILogger logger, ActionPurpose purpose, Guid userId, string error);
}
