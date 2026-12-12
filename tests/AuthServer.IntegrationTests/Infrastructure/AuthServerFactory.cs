using System.Collections.Concurrent;
using AuthServer.Core.Email;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Testcontainers.PostgreSql;

[assembly: AssemblyFixture(typeof(AuthServer.IntegrationTests.Infrastructure.AuthServerFactory))]

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// The real host, against a throwaway PostgreSQL started in Docker, shared by every test.
/// Tests stay independent by creating their own users, clients and scopes.
/// </summary>
public sealed class AuthServerFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string AdminEmail = "admin@authserver.test";
    public const string AdminPassword = "Admin-Passw0rd";

    private readonly PostgreSqlContainer _database = new PostgreSqlBuilder("postgres:17-alpine").Build();

    public CapturingEmailSender Emails { get; } = new();

    public async ValueTask InitializeAsync()
    {
        await _database.StartAsync();

        // Start the host now, once. Started lazily, tests running in parallel would each start one.
        _ = Services;
    }

    /// <summary>A client that keeps cookies and doesn't follow redirects, like a browser driven step by step.</summary>
    public TestBrowser CreateBrowser() => new(CreateClient(new WebApplicationFactoryClientOptions
    {
        AllowAutoRedirect = false,
        BaseAddress = new Uri("https://localhost"),
        HandleCookies = true,
    }));

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:AuthServer", _database.GetConnectionString());
        builder.UseSetting("Database:ApplyMigrationsOnStartup", "true");
        builder.UseSetting("AuthServer:Credentials:Mode", "Ephemeral");
        builder.UseSetting("AuthServer:Bootstrap:Email", AdminEmail);
        builder.UseSetting("AuthServer:Bootstrap:Password", AdminPassword);
        builder.ConfigureTestServices(services => services.AddSingleton<IEmailSender>(Emails));
    }

    public override async ValueTask DisposeAsync()
    {
        await base.DisposeAsync();
        await _database.DisposeAsync();
    }
}

public sealed class CapturingEmailSender : IEmailSender
{
    private readonly ConcurrentQueue<EmailMessage> _messages = new();

    public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default)
    {
        _messages.Enqueue(message);
        return Task.CompletedTask;
    }

    public EmailMessage? LastSentTo(string address) =>
        _messages.LastOrDefault(message => string.Equals(message.To, address, StringComparison.OrdinalIgnoreCase));
}
