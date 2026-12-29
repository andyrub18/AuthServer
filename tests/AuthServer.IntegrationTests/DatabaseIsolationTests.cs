using System.Security.Cryptography;
using AuthServer.Core.Keys;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The database keeps tenants apart even when the server's own filters are bypassed: PostgreSQL row-level security,
/// checked here with plain SQL as the server's role (ADR-0001).
/// </summary>
public sealed class DatabaseIsolationTests(AuthServerFactory factory)
{
    // The tables whose rows belong to no tenant. Any other table must have tenant_id and the policy.
    private static readonly string[] SharedTables = ["__ef_migrations_history", "data_protection_keys", "tenants"];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Every_other_table_has_forced_row_level_security_on_tenant_id()
    {
        await using var connection = await OpenAsync(factory.AppConnectionString);
        await using var command = new NpgsqlCommand(
            """
            SELECT c.relname,
                   EXISTS (SELECT 1 FROM information_schema.columns col
                           WHERE col.table_schema = 'auth' AND col.table_name = c.relname AND col.column_name = 'tenant_id'),
                   c.relrowsecurity,
                   c.relforcerowsecurity,
                   EXISTS (SELECT 1 FROM pg_policies p
                           WHERE p.schemaname = 'auth' AND p.tablename = c.relname AND p.policyname = 'tenant_isolation')
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'auth' AND c.relkind = 'r'
            ORDER BY c.relname
            """, connection);
        await using var reader = await command.ExecuteReaderAsync(Cancellation);

        var tenantTables = new List<string>();
        while (await reader.ReadAsync(Cancellation))
        {
            var table = reader.GetString(0);
            if (SharedTables.Contains(table))
                continue;

            Assert.True(reader.GetBoolean(1), $"auth.{table} has no tenant_id.");
            Assert.True(reader.GetBoolean(2) && reader.GetBoolean(3), $"auth.{table} doesn't force row-level security.");
            Assert.True(reader.GetBoolean(4), $"auth.{table} has no tenant_isolation policy.");
            tenantTables.Add(table);
        }

        Assert.Contains("users", tenantTables);
        Assert.Contains("openiddict_tokens", tenantTables);
        Assert.Contains("signing_keys", tenantTables);
        Assert.Contains("tenant_logos", tenantTables);
        Assert.Contains("email_templates", tenantTables);
        Assert.All(["connections", "connection_domains", "external_logins", "answered_requests", "directory_attempts"], table => Assert.Contains(table, tenantTables));
    }

    [Fact]
    public async Task The_server_s_role_sees_only_the_rows_of_the_tenant_it_has_set()
    {
        var (a, userOfA) = await CreateTenantWithUserAsync();
        var (_, userOfB) = await CreateTenantWithUserAsync();
        await using var connection = await OpenAsync(factory.AppConnectionString);

        Assert.Empty(await VisibleUsersAsync(connection, userOfA.Id, userOfB.Id));

        await SetTenantAsync(connection, a.Id);
        Assert.Equal([userOfA.Id], await VisibleUsersAsync(connection, userOfA.Id, userOfB.Id));
    }

    [Fact]
    public async Task The_server_s_role_cannot_change_or_write_another_tenant_s_rows()
    {
        var (a, _) = await CreateTenantWithUserAsync();
        var (b, userOfB) = await CreateTenantWithUserAsync();
        await using var connection = await OpenAsync(factory.AppConnectionString);
        await SetTenantAsync(connection, a.Id);

        await using var update = new NpgsqlCommand("UPDATE auth.users SET first_name = 'Mallory' WHERE id = @id", connection);
        update.Parameters.AddWithValue("id", userOfB.Id);
        Assert.Equal(0, await update.ExecuteNonQueryAsync(Cancellation));

        await using var insert = new NpgsqlCommand(
            "INSERT INTO auth.signing_keys (id, tenant_id, algorithm, protected_key, created_at) VALUES (@id, @tenant, 'RS256', '\\x00', now())",
            connection);
        insert.Parameters.AddWithValue("id", Guid.CreateVersion7());
        insert.Parameters.AddWithValue("tenant", b.Id);
        var error = await Assert.ThrowsAsync<PostgresException>(() => insert.ExecuteNonQueryAsync(Cancellation));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, error.SqlState);
    }

    [Fact]
    public async Task Without_a_tenant_the_server_s_queries_return_nothing()
    {
        var (_, user) = await CreateTenantWithUserAsync();
        await using var scope = factory.Services.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthServerDbContext>();

        Assert.False(await db.Users.AnyAsync(row => row.Id == user.Id, Cancellation));
    }

    [Fact]
    public async Task The_server_refuses_to_save_a_row_for_another_tenant()
    {
        var (a, _) = await CreateTenantWithUserAsync();
        var (b, _) = await CreateTenantWithUserAsync();

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            factory.UseAsync<AuthServerDbContext, int>(a, db =>
            {
                db.SigningKeys.Add(new SigningKey { TenantId = b.Id, Algorithm = "RS256", ProtectedKey = [0], CreatedAt = DateTimeOffset.UtcNow });
                return db.SaveChangesAsync(Cancellation);
            }));

        Assert.Equal("Cannot save a SigningKey of another tenant.", error.Message);
    }

    [Fact]
    public async Task The_server_refuses_to_move_a_row_to_another_tenant()
    {
        var (a, user) = await CreateTenantWithUserAsync();
        var (b, _) = await CreateTenantWithUserAsync();

        var error = await Assert.ThrowsAsync<InvalidOperationException>(() =>
            factory.UseAsync<AuthServerDbContext, int>(a, async db =>
            {
                var row = await db.Users.SingleAsync(candidate => candidate.Id == user.Id, Cancellation);
                row.TenantId = b.Id;
                return await db.SaveChangesAsync(Cancellation);
            }));

        Assert.Equal("Cannot save a User of another tenant.", error.Message);
    }

    [Fact]
    public async Task Raw_sql_through_the_server_s_own_connections_sees_only_the_current_tenant()
    {
        var (a, user) = await CreateTenantWithUserAsync();

        // No EF Core filter applies to raw SQL: only row-level security, fed by the connection interceptor.
        Assert.Equal(1, await factory.UseAsync<AuthServerDbContext, int>(a, db => CountUserAsync(db, user.Id)));

        // The connection goes back to the pool; the next scope, without a tenant, must not inherit tenant A.
        await using var scope = factory.Services.CreateAsyncScope();
        Assert.Equal(0, await CountUserAsync(scope.ServiceProvider.GetRequiredService<AuthServerDbContext>(), user.Id));
    }

    [Fact]
    public async Task Instances_creating_a_tenant_s_first_key_at_once_keep_only_one()
    {
        var tenant = await factory.CreateTenantAsync();

        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => factory.UseAsync<ISigningKeyStore, bool>(tenant, async store =>
        {
            await store.AddFirstAsync(new SigningKey { Algorithm = "RS256", ProtectedKey = [0], CreatedAt = DateTimeOffset.UtcNow }, Cancellation);
            return true;
        })));

        Assert.Equal(1, await factory.UseAsync<ISigningKeyStore, int>(tenant, async store => (await store.ListAsync(Cancellation)).Count));
    }

    [Fact]
    public async Task A_signing_key_copied_into_another_tenant_s_row_is_unusable_there()
    {
        var a = await factory.CreateTenantAsync();
        var b = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();
        await Oidc.DiscoverAsync(browser.Http, a); // creates A's key

        await using (var connection = await OpenAsync(factory.SuperuserConnectionString))
        {
            await using var copy = new NpgsqlCommand(
                "INSERT INTO auth.signing_keys (id, tenant_id, algorithm, protected_key, created_at) " +
                "SELECT @id, @b, algorithm, protected_key, now() FROM auth.signing_keys WHERE tenant_id = @a", connection);
            copy.Parameters.AddWithValue("id", Guid.CreateVersion7());
            copy.Parameters.AddWithValue("a", a.Id);
            copy.Parameters.AddWithValue("b", b.Id);
            Assert.Equal(1, await copy.ExecuteNonQueryAsync(Cancellation));
        }

        // The key is bound to tenant A: tenant B's requests fail (a 500 behind Kestrel), and never fall back to another key.
        await Assert.ThrowsAsync<CryptographicException>(() => browser.GetAsync(b.Url(".well-known/jwks")));
    }

    [Fact]
    public async Task A_role_that_bypasses_row_level_security_is_detected()
    {
        Assert.True(await BypassesRowLevelSecurityAsync(factory.SuperuserConnectionString));
        Assert.False(await BypassesRowLevelSecurityAsync(factory.AppConnectionString));
    }

    private async Task<(TestTenant Tenant, User User)> CreateTenantWithUserAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        return (tenant, await factory.CreateUserAsync(tenant));
    }

    private static async Task<NpgsqlConnection> OpenAsync(string connectionString)
    {
        var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync(Cancellation);
        return connection;
    }

    private static async Task SetTenantAsync(NpgsqlConnection connection, Guid tenantId)
    {
        await using var command = new NpgsqlCommand("SELECT set_config('authserver.tenant_id', @tenant, false)", connection);
        command.Parameters.AddWithValue("tenant", tenantId.ToString());
        await command.ExecuteScalarAsync(Cancellation);
    }

    private static async Task<List<Guid>> VisibleUsersAsync(NpgsqlConnection connection, params Guid[] ids)
    {
        await using var command = new NpgsqlCommand("SELECT id FROM auth.users WHERE id = ANY(@ids)", connection);
        command.Parameters.AddWithValue("ids", ids);
        await using var reader = await command.ExecuteReaderAsync(Cancellation);

        var visible = new List<Guid>();
        while (await reader.ReadAsync(Cancellation))
            visible.Add(reader.GetGuid(0));
        return visible;
    }

    private static Task<int> CountUserAsync(AuthServerDbContext db, Guid userId) =>
        db.Database.SqlQuery<int>($"SELECT count(*)::int AS \"Value\" FROM auth.users WHERE id = {userId}").SingleAsync(Cancellation);

    private static async Task<bool> BypassesRowLevelSecurityAsync(string connectionString)
    {
        var options = new DbContextOptionsBuilder<AuthServerDbContext>().UseNpgsql(connectionString).Options;
        await using var db = new AuthServerDbContext(options, new TenantContext());
        return await db.Database.BypassesRowLevelSecurityAsync(Cancellation);
    }
}
