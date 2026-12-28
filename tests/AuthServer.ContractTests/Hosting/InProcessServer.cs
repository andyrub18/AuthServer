using AuthServer.Core;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;
using Testcontainers.PostgreSql;

namespace AuthServer.ContractTests.Hosting;

/// <summary>
/// The real Host on a throwaway PostgreSQL, as the integration tests run it, with what a consumer would set up by hand: a tenant, a
/// service client with the admin scopes the suite uses, and an operators' client. The only place the suite touches the server's code.
/// </summary>
internal sealed class InProcessServer : WebApplicationFactory<Program>
{
    public const string Origin = "https://localhost";

    private readonly PostgreSqlContainer _database = new PostgreSqlBuilder("postgres:17-alpine").Build();
    private string _connectionString = string.Empty;

    public string TenantSlug { get; private set; } = string.Empty;

    public ContractCredentials Client { get; private set; } = null!;

    public ContractCredentials Operator { get; private set; } = null!;

    public async Task StartAsync()
    {
        await _database.StartAsync();
        _connectionString = await CreateAppDatabaseAsync();

        // Starts the host, which migrates the database and creates the operators' tenant.
        _ = Services;

        var system = await FindTenantAsync(Tenant.SystemSlug);
        var created = await UseAsync<TenantService, AdminResult<Tenant>>(system, tenants =>
            tenants.CreateAsync(new TenantInput("contract", "Contract suite", SignUpMode.Closed)));
        var tenant = Succeeded(created);
        TenantSlug = tenant.Slug;

        Client = await CreateServiceClientAsync(
            tenant, AdminScopes.UsersManage, AdminScopes.AuditRead, AdminScopes.ClientsManage, AdminScopes.TenantManage, AdminScopes.ConnectionsManage,
            AdminScopes.ScimManage);
        Operator = await CreateServiceClientAsync(system, AdminScopes.TenantsManage);
    }

    public HttpClient CreateHttpClient() => CreateDefaultClient(new Uri(Origin));

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseEnvironment("Testing");
        builder.UseSetting("ConnectionStrings:AuthServer", _connectionString);
        builder.UseSetting("Database:ApplyMigrationsOnStartup", "true");
        builder.UseSetting("AuthServer:Credentials:Mode", "Ephemeral");
        builder.UseSetting("AuthServer:PublicOrigin", Origin);
        // A mail sink, as the README asks of a server the suite runs against.
        builder.ConfigureTestServices(services => services.AddSingleton<IEmailSender, DiscardingEmailSender>());
    }

    private async Task<ContractCredentials> CreateServiceClientAsync(Tenant tenant, params string[] scopes)
    {
        var clientId = $"contract-{Guid.NewGuid():N}";
        var result = await UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients =>
            clients.CreateAsync(new ClientInput(clientId, "Contract suite", ClientType.Service, [], [], scopes)));
        return new ContractCredentials(clientId, Succeeded(result).ClientSecret!);
    }

    private async Task<Tenant> FindTenantAsync(string slug)
    {
        await using var scope = Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindBySlugAsync(slug)
            ?? throw new InvalidOperationException($"The tenant '{slug}' doesn't exist.");
    }

    private async Task<TResult> UseAsync<TService, TResult>(Tenant tenant, Func<TService, Task<TResult>> action)
        where TService : notnull
    {
        await using var scope = Services.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(tenant));
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    private static T Succeeded<T>(AdminResult<T> result) =>
        result.Succeeded ? result.Value! : throw new InvalidOperationException(string.Join(" ", result.Errors));

    /// <summary>The role and database the deployment instructions ask for (deploy/postgres/init): row-level security applies.</summary>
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

    private sealed class DiscardingEmailSender : IEmailSender
    {
        public Task SendAsync(EmailMessage message, CancellationToken cancellationToken = default) => Task.CompletedTask;
    }
}
