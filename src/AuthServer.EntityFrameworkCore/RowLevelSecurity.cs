using System.Data.Common;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;
using Microsoft.EntityFrameworkCore.Infrastructure;
using Microsoft.EntityFrameworkCore.Migrations;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace AuthServer.EntityFrameworkCore;

/// <summary>PostgreSQL row-level security, the database's half of tenant isolation (ADR-0001).</summary>
internal static class RowLevelSecurity
{
    /// <summary>The session setting the policies read. Its own name, so an app sharing the database can have its own.</summary>
    public const string TenantSetting = "authserver.tenant_id";

    public const string PolicyName = "tenant_isolation";

    /// <summary>
    /// The transaction setting that <c>auth.audit_events</c>' append-only trigger reads: a delete passes only for events older than
    /// this time (ADR-0006). Only the retention sweep sets it, for its own transaction (<see cref="AuditStore"/>).
    /// </summary>
    public const string AuditSweepSetting = "authserver.audit_sweep_before";

    /// <summary>Enables and forces row-level security on a tenant-owned table, with its one policy. Call it in the migration that creates the table.</summary>
    public static void EnableTenantRls(this MigrationBuilder migration, string table) => migration.Sql($"""
        ALTER TABLE {AuthServerDbContext.Schema}.{table} ENABLE ROW LEVEL SECURITY;
        ALTER TABLE {AuthServerDbContext.Schema}.{table} FORCE ROW LEVEL SECURITY;
        CREATE POLICY {PolicyName} ON {AuthServerDbContext.Schema}.{table}
            USING (tenant_id = NULLIF(current_setting('{TenantSetting}', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('{TenantSetting}', true), '')::uuid);
        """);

    /// <summary>Whether the connection's role skips row-level security: a superuser, or a role with BYPASSRLS.</summary>
    public static Task<bool> BypassesRowLevelSecurityAsync(this DatabaseFacade database, CancellationToken cancellationToken = default) =>
        database.SqlQuery<bool>($"SELECT rolsuper OR rolbypassrls AS \"Value\" FROM pg_roles WHERE rolname = current_user")
            .SingleAsync(cancellationToken);

    /// <summary>
    /// The tables with a <c>tenant_id</c> whose rows the database doesn't keep apart: row-level security off, not forced,
    /// or without the tenant policy. Empty when the migrations ran as written.
    /// </summary>
    public static async Task<IReadOnlyList<string>> FindTablesWithoutTenantIsolationAsync(
        this DatabaseFacade database, CancellationToken cancellationToken = default) =>
        await database.SqlQuery<string>($"""
            SELECT c.relname AS "Value"
            FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = {AuthServerDbContext.Schema} AND c.relkind = 'r'
              AND EXISTS (SELECT 1 FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attname = 'tenant_id' AND NOT a.attisdropped)
              AND NOT (c.relrowsecurity AND c.relforcerowsecurity
                       AND EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND p.polname = {PolicyName}))
            """).ToListAsync(cancellationToken);
}

/// <summary>Gives each connection EF Core opens the current tenant, for the row-level security policies. Empty without a tenant.</summary>
internal sealed class TenantConnectionInterceptor : DbConnectionInterceptor
{
    public override void ConnectionOpened(DbConnection connection, ConnectionEndEventData eventData)
    {
        using var command = CreateCommand(connection, eventData.Context);
        command.ExecuteNonQuery();
    }

    public override async Task ConnectionOpenedAsync(DbConnection connection, ConnectionEndEventData eventData, CancellationToken cancellationToken = default)
    {
        await using var command = CreateCommand(connection, eventData.Context);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private static DbCommand CreateCommand(DbConnection connection, DbContext? context)
    {
        var command = connection.CreateCommand();
        command.CommandText = $"SELECT set_config('{RowLevelSecurity.TenantSetting}', @tenant, false)";

        var tenant = command.CreateParameter();
        tenant.ParameterName = "tenant";
        tenant.Value = (context as AuthServerDbContext)?.CurrentTenantId?.ToString() ?? string.Empty;
        command.Parameters.Add(tenant);
        return command;
    }
}

/// <summary>Refuses to start when row-level security wouldn't apply to the server's connections, or isn't in place on a tenant table.</summary>
internal sealed class DatabaseRoleCheck(IServiceScopeFactory scopes) : IHostedService
{
    public async Task StartAsync(CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        var database = scope.ServiceProvider.GetRequiredService<AuthServerDbContext>().Database;

        if (await database.BypassesRowLevelSecurityAsync(cancellationToken))
            throw new InvalidOperationException(
                "AuthServer connects to PostgreSQL as a superuser or a role with BYPASSRLS, which would turn off tenant isolation " +
                "(row-level security). Connect as an ordinary role: see README.md.");

        // Before the first migration there are no tables yet, and nothing to check.
        var unprotected = await database.FindTablesWithoutTenantIsolationAsync(cancellationToken);
        if (unprotected.Count > 0)
            throw new InvalidOperationException(
                $"Row-level security isn't in place on {string.Join(", ", unprotected)}: tenant isolation would rest on the server's " +
                "query filters alone. Apply AuthServer's migrations as written.");
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
