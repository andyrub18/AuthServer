using AuthServer.Core;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The retention sweep, and the one way through the append-only trigger it uses (ADR-0006). Each test makes tenants of its own, and
/// sweeps them with the default retention; the shared server's own is too long to delete anything.
/// </summary>
public sealed class AuditRetentionTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Events_past_their_retention_are_deleted_and_the_others_stay()
    {
        var tenant = await factory.CreateTenantAsync();
        await AddEventAsync(tenant, "past", days: 366);
        await AddEventAsync(tenant, "within", days: 364);
        await AddEventAsync(tenant, "new", days: 0);

        Assert.Equal(1, await SweepAsync(tenant));

        Assert.Equal(["new", "within"], await EventsOfAsync(tenant));
        Assert.Equal(0, await SweepAsync(tenant));
    }

    [Fact]
    public async Task A_sweep_deletes_nothing_in_another_tenant()
    {
        var (swept, other) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        await AddEventAsync(swept, "past", days: 366);
        await AddEventAsync(other, "past", days: 366);

        Assert.Equal(1, await SweepAsync(swept));

        Assert.Equal(["past"], await EventsOfAsync(other));
    }

    [Fact]
    public async Task A_batch_takes_the_oldest_events_first()
    {
        var tenant = await factory.CreateTenantAsync();
        foreach (var days in new[] { 367, 369, 368 })
            await AddEventAsync(tenant, $"{days}", days);

        Assert.Equal(2, await factory.UseAsync<IAuditStore, int>(tenant, store =>
            store.DeleteBeforeAsync(DateTimeOffset.UtcNow.AddDays(-365), 2, Cancellation)));

        Assert.Equal(["367"], await EventsOfAsync(tenant));
    }

    // No id is older than 1970, where the longest retentions reach: the sweep must not fail on them, every hour in every tenant.
    [Fact]
    public async Task The_longest_retention_deletes_nothing()
    {
        var tenant = await factory.CreateTenantAsync();
        await AddEventAsync(tenant, "past", days: 366);

        Assert.Equal(0, await SweepAsync(tenant, AuditSettings.MaxRetention));

        Assert.Equal(["past"], await EventsOfAsync(tenant));
    }

    // The server's own sweep, on its timer: with a longer retention than the default, so the event it keeps shows it read the setting.
    [Fact]
    public async Task The_server_sweeps_every_tenant_on_its_own_suspended_ones_too()
    {
        var (active, suspended) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        foreach (var tenant in new[] { active, suspended })
        {
            await AddEventAsync(tenant, "past", days: 401);
            await AddEventAsync(tenant, "within", days: 399);
        }
        var update = await factory.UseAsync<TenantService, AdminResult>(factory.System, tenants =>
            tenants.UpdateAsync(suspended.Id, new TenantUpdate("Suspended", SignUpMode.Closed, TenantStatus.Suspended, Theme: null), Cancellation));
        Assert.True(update.Succeeded, string.Join(" ", update.Errors));

        await using var server = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("AuthServer:AuditRetention", "400.00:00:00");
            builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(new HurriedClock()));
        });
        _ = server.Services;

        foreach (var tenant in new[] { active, suspended })
        {
            await TestData.EventuallyAsync(async () => !(await EventsOfAsync(tenant)).Contains("past"));
            Assert.Equal(["within"], await EventsOfAsync(tenant));
        }

        // And again, not only once after the start.
        await AddEventAsync(active, "later", days: 401);
        await TestData.EventuallyAsync(async () => !(await EventsOfAsync(active)).Contains("later"));
    }

    // Append-only outside a sweep, however old the event: not even for the database's superuser, who bypasses row-level security.
    [Theory]
    [InlineData("DELETE FROM auth.audit_events WHERE tenant_id = @tenant")]
    [InlineData("SELECT set_config('authserver.audit_sweep_before', '', true); DELETE FROM auth.audit_events WHERE tenant_id = @tenant")]
    [InlineData("SELECT set_config('authserver.audit_sweep_before', (now() - interval '365 days')::text, true); DELETE FROM auth.audit_events WHERE tenant_id = @tenant")]
    [InlineData("SELECT set_config('authserver.audit_sweep_before', now()::text, true); UPDATE auth.audit_events SET action = 'user.nothing_happened' WHERE tenant_id = @tenant")]
    [InlineData("SELECT set_config('authserver.audit_sweep_before', now()::text, true); TRUNCATE auth.audit_events")]
    public async Task The_database_refuses_every_other_change(string sql)
    {
        var tenant = await factory.CreateTenantAsync();
        await AddEventAsync(tenant, "past", days: 366);
        await AddEventAsync(tenant, "within", days: 364);
        await using var connection = await OpenAsSuperuserAsync();

        var refused = await Assert.ThrowsAsync<PostgresException>(() => ExecuteAsync(connection, sql, tenant));

        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, refused.SqlState);
        Assert.Equal(["past", "within"], await EventsOfAsync(tenant));
    }

    // On the connection the sweep used, still open: what it may delete ends with its transaction, not with the connection.
    [Fact]
    public async Task A_sweep_leaves_the_table_append_only_behind_it()
    {
        var tenant = await factory.CreateTenantAsync();
        await AddEventAsync(tenant, "older", days: 367);
        await AddEventAsync(tenant, "past", days: 366);

        var refused = await factory.UseAsync<AuthServerDbContext, PostgresException>(tenant, async db =>
        {
            await db.Database.OpenConnectionAsync(Cancellation);
            Assert.Equal(1, await new AuditStore(db).DeleteBeforeAsync(DateTimeOffset.UtcNow.AddDays(-365), 1, Cancellation));
            return await Assert.ThrowsAsync<PostgresException>(() => db.AuditEvents.ExecuteDeleteAsync(Cancellation));
        });

        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, refused.SqlState);
        Assert.Equal(["past"], await EventsOfAsync(tenant));
    }

    // Written as the server would have written it that long ago: an event's id is as old as the event.
    private Task AddEventAsync(TestTenant tenant, string name, int days) =>
        factory.UseAsync<IAuditStore, bool>(tenant, async store =>
        {
            var occurredAt = DateTimeOffset.UtcNow.AddDays(-days);
            await store.AddAsync(new AuditEvent
            {
                Id = Guid.CreateVersion7(occurredAt),
                OccurredAt = occurredAt,
                Action = AuditActions.ClientCreated,
                SubjectType = AuditSubjectTypes.Client,
                SubjectId = name,
            }, Cancellation);
            return true;
        });

    private Task<int> SweepAsync(TestTenant tenant, TimeSpan? retention = null) =>
        factory.UseAsync<IAuditStore, int>(tenant, store => new AuditRetentionService(
            store, Options.Create(new AuditSettings { Retention = retention ?? AuditSettings.DefaultRetention }), TimeProvider.System)
            .DeleteExpiredAsync(Cancellation));

    private async Task<IEnumerable<string?>> EventsOfAsync(TestTenant tenant) =>
        (await factory.AuditEventsAsync(tenant, e => true)).Select(e => e.SubjectId).Order(StringComparer.Ordinal);

    private async Task<NpgsqlConnection> OpenAsSuperuserAsync()
    {
        var connection = new NpgsqlConnection(factory.SuperuserConnectionString);
        await connection.OpenAsync(Cancellation);
        return connection;
    }

    // Several statements in one command run in one transaction.
    private static async Task ExecuteAsync(NpgsqlConnection connection, string sql, TestTenant tenant)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        command.Parameters.AddWithValue("tenant", tenant.Id);
        await command.ExecuteNonQueryAsync(Cancellation);
    }
}
