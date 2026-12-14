using System.Collections.Concurrent;
using System.Net;
using AuthServer.AspNetCore;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.Mvc.Testing.Handlers;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Testcontainers.PostgreSql;

[assembly: AssemblyFixture(typeof(AuthServer.IntegrationTests.Infrastructure.AuthServerFactory))]

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// The real host, against a throwaway PostgreSQL started in Docker, shared by every test.
/// Tests stay independent by creating their own users, clients, scopes and, when they need them, tenants.
/// </summary>
/// <remarks>
/// The server connects as an ordinary role, as in production, so row-level security applies to it.
/// The container's superuser is only for tests that need to look past it.
/// </remarks>
public sealed class AuthServerFactory : WebApplicationFactory<Program>, IAsyncLifetime
{
    public const string AdminEmail = "admin@authserver.test";
    public const string AdminPassword = "Admin-Passw0rd";

    /// <summary>The server's configured public address: emailed links start with it, whatever host a request named.</summary>
    public const string PublicOrigin = "https://localhost";

    private readonly PostgreSqlContainer _database = new PostgreSqlBuilder("postgres:17-alpine").Build();

    public CapturingEmailSender Emails { get; } = new();

    /// <summary>A tenant with open sign-up, shared by the tests that don't need one of their own.</summary>
    public TestTenant Tenant { get; private set; } = null!;

    /// <summary>The operators' tenant, where the bootstrap administrator lives.</summary>
    public TestTenant System { get; private set; } = null!;

    /// <summary>The server's own connection: an ordinary role, subject to row-level security.</summary>
    public string AppConnectionString { get; private set; } = string.Empty;

    /// <summary>The container's superuser on the server's database: it bypasses row-level security.</summary>
    public string SuperuserConnectionString =>
        new NpgsqlConnectionStringBuilder(_database.GetConnectionString()) { Database = "authserver" }.ConnectionString;

    public async ValueTask InitializeAsync()
    {
        await _database.StartAsync();
        AppConnectionString = await CreateAppDatabaseAsync();

        // Start the host now, once. Started lazily, tests running in parallel would each start one.
        _ = Services;

        System = await this.FindTenantAsync(Core.Tenancy.Tenant.SystemSlug);
        Tenant = await this.CreateTenantAsync(SignUpMode.Open);
    }

    /// <summary>A client that keeps cookies and doesn't follow redirects, like a browser driven step by step.</summary>
    public TestBrowser CreateBrowser()
    {
        var cookies = new CookieContainer();
        return new TestBrowser(CreateDefaultClient(new Uri("https://localhost"), new CookieContainerHandler(cookies)), cookies);
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:AuthServer", AppConnectionString);
        builder.UseSetting("Database:ApplyMigrationsOnStartup", "true");
        builder.UseSetting("AuthServer:Credentials:Mode", "Ephemeral");
        builder.UseSetting("AuthServer:PublicOrigin", PublicOrigin);
        builder.UseSetting("AuthServer:Bootstrap:Email", AdminEmail);
        builder.UseSetting("AuthServer:Bootstrap:Password", AdminPassword);
        builder.ConfigureTestServices(services =>
        {
            services.AddSingleton<IEmailSender>(Emails);

            // An embedding app's own Identity cookies: AuthServer must never sign anyone out of them.
            services.AddAuthentication()
                .AddCookie(IdentityConstants.ExternalScheme)
                .AddCookie(IdentityConstants.TwoFactorUserIdScheme);

            // Check the security stamp on every request rather than every 30 minutes, so each test goes through the refresh of the
            // session's claims (OnRefreshingPrincipal): a claim lost there would sign users out half an hour after signing in.
            services.Configure<SecurityStampValidatorOptions>(
                AuthServerDefaults.AuthenticationScheme, options => options.ValidationInterval = TimeSpan.Zero);
        });
    }

    /// <summary>The role and database the deployment instructions ask for (deploy/postgres/init).</summary>
    private async Task<string> CreateAppDatabaseAsync()
    {
        await using var connection = new NpgsqlConnection(_database.GetConnectionString());
        await connection.OpenAsync();

        foreach (var sql in new[]
        {
            "CREATE ROLE authserver_app LOGIN PASSWORD 'app-passw0rd' NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS",
            "CREATE DATABASE authserver OWNER authserver_app",
        })
        {
            await using var command = new NpgsqlCommand(sql, connection);
            await command.ExecuteNonQueryAsync();
        }

        return new NpgsqlConnectionStringBuilder(_database.GetConnectionString())
        {
            Database = "authserver",
            Username = "authserver_app",
            Password = "app-passw0rd",
        }.ConnectionString;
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
