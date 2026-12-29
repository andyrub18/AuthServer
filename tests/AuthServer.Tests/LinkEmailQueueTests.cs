using AuthServer.AspNetCore.Identity;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;

namespace AuthServer.Tests;

/// <summary>The queue of "forgot password" emails (ADR-0014).</summary>
public sealed class LinkEmailQueueTests
{
    private static readonly CurrentTenant Tenant = new(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed);

    [Fact]
    public void A_queued_email_prints_neither_its_address_nor_its_link()
    {
        var userId = Guid.NewGuid();
        var email = new QueuedLinkEmail(Tenant, userId, ActionPurpose.PasswordReset, "the-secret", EmailMessages.PasswordResetRequested,
            new EmailRecipient("someone@example.test", "Alex", "Morgan", "fr"), "https://x/?token=the-secret", TimeSpan.FromHours(1));

        var printed = email.ToString();

        Assert.Equal($"QueuedLinkEmail {{ UserId = {userId}, Purpose = PasswordReset }}", printed);
    }

    [Fact]
    public void A_full_queue_takes_no_more_emails()
    {
        var queue = new LinkEmailQueue();
        for (var count = 0; count < LinkEmailQueue.Capacity; count++)
            Assert.True(queue.TryEnqueue(Email()));

        Assert.False(queue.TryEnqueue(Email()));
    }

    [Fact]
    public void A_stopped_queue_takes_no_more_emails()
    {
        var queue = new LinkEmailQueue();

        queue.Complete();

        Assert.False(queue.TryEnqueue(Email()));
    }

    [Fact]
    public async Task The_sender_sees_the_tenant_that_queued_the_email()
    {
        var seen = new List<CurrentTenant?>();
        await using var services = Services(provider => new Sender(_ => seen.Add(provider.GetRequiredService<ITenantContext>().Current)));

        await SendAsync(services, Email());

        Assert.Equal([Tenant], seen);
    }

    [Fact]
    public async Task The_email_is_composed_in_the_tenant_that_queued_it()
    {
        var sent = new List<EmailMessage>();
        await using var services = Services(_ => new Sender(sent.Add));

        await SendAsync(services, Email());

        var message = Assert.Single(sent);
        Assert.Equal("a@example.test", message.To);
        Assert.Contains("Acme", message.TextBody, StringComparison.Ordinal);
        Assert.Contains("https://x/?token=secret", message.TextBody, StringComparison.Ordinal);
    }

    [Fact]
    public async Task A_scope_that_fails_to_close_doesn_t_stop_the_next_email()
    {
        var sent = 0;
        await using var services = Services(_ => new Sender(_ => sent++, failsToClose: true));

        await SendAsync(services, Email(), Email());

        Assert.Equal(2, sent);
    }

    private static ServiceProvider Services(Func<IServiceProvider, IEmailSender> sender) =>
        new ServiceCollection()
            .AddScoped<TenantContext>()
            .AddScoped<ITenantContext>(provider => provider.GetRequiredService<TenantContext>())
            .AddScoped(sender)
            .AddScoped<IEmailTemplateStore, EmailTemplateTests.FakeTemplateStore>()
            .AddScoped<ITenantLogoStore, EmailTemplateTests.FakeLogoStore>()
            .AddScoped<ITenantPublicUrls, EmailTemplateTests.FakePublicUrls>()
            .AddSingleton(new ThemeCatalog([]))
            .AddScoped<EmailComposer>()
            .BuildServiceProvider();

    // Queues the emails, then stops the sender, which sends what's queued first.
    private static async Task SendAsync(IServiceProvider services, params QueuedLinkEmail[] emails)
    {
        var queue = new LinkEmailQueue();
        var sender = new LinkEmailSender(queue, services.GetRequiredService<IServiceScopeFactory>(), NullLogger<LinkEmailSender>.Instance);
        await sender.StartAsync(TestContext.Current.CancellationToken);
        foreach (var email in emails)
            Assert.True(queue.TryEnqueue(email));

        await sender.StopAsync(TestContext.Current.CancellationToken);
    }

    private sealed class Sender(Action<EmailMessage> onSend, bool failsToClose = false) : IEmailSender, IAsyncDisposable
    {
        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default)
        {
            onSend(message);
            return Task.CompletedTask;
        }

        public ValueTask DisposeAsync() => failsToClose ? throw new InvalidOperationException("Closing failed.") : ValueTask.CompletedTask;
    }

    private static QueuedLinkEmail Email() =>
        new(Tenant, Guid.NewGuid(), ActionPurpose.PasswordReset, "secret", EmailMessages.PasswordResetRequested,
            new EmailRecipient("a@example.test", null, null, null), "https://x/?token=secret", TimeSpan.FromHours(1));
}
