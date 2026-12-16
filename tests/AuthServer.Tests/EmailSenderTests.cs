using AuthServer.Core.Email;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthServer.Tests;

/// <summary>What an email sender and its message let into a log (ADR-0013).</summary>
public sealed class EmailSenderTests
{
    private static readonly EmailMessage Message = new(
        "grace@example.test", "Set up your account", "<p><a href=\"https://id.example.test/link?token=secret-link\">Set up</a></p>",
        "https://id.example.test/link?token=secret-link");

    [Fact]
    public async Task Without_smtp_outside_development_the_sender_refuses_and_says_why_without_the_message()
    {
        // The caller logs the exception's type alone, so the operator learns from this entry that SMTP isn't configured.
        var logger = new ListLogger();
        var sender = new LogEmailSender(logger, new Environment(Environments.Production));

        await Assert.ThrowsAsync<InvalidOperationException>(() => sender.SendAsync(Message, TestContext.Current.CancellationToken));

        var entry = Assert.Single(logger.Entries);
        Assert.Equal(LogLevel.Error, entry.Level);
        Assert.Contains("No SMTP server is configured", entry.Message);
        Assert.DoesNotContain(Message.To, entry.Message);
        Assert.DoesNotContain("secret-link", entry.Message);
    }

    [Fact]
    public void An_email_message_prints_neither_its_address_nor_its_bodies()
    {
        // An embedding app's sender might log the message it was given.
        var printed = Message.ToString();

        Assert.DoesNotContain(Message.To, printed);
        Assert.DoesNotContain("secret-link", printed);
        Assert.Contains(Message.Subject, printed);
    }

    private sealed class ListLogger : ILogger<LogEmailSender>
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, $"{formatter(state, exception)} {exception}"));
    }

    private sealed class Environment(string name) : IHostEnvironment
    {
        public string EnvironmentName { get; set; } = name;

        public string ApplicationName { get; set; } = "AuthServer.Tests";

        public string ContentRootPath { get; set; } = AppContext.BaseDirectory;

        public IFileProvider ContentRootFileProvider { get; set; } = new NullFileProvider();
    }
}
