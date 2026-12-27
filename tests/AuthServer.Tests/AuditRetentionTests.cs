using AuthServer.AspNetCore.Audit;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthServer.Tests;

/// <summary>How long audit events are kept, and what the sweep deletes (ADR-0006).</summary>
public sealed class AuditRetentionTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 27, 9, 30, 0, TimeSpan.Zero);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public void Events_are_kept_a_year_by_default()
    {
        Assert.Equal(TimeSpan.FromDays(365), SettingsWith([]).Retention);
    }

    [Theory]
    [InlineData("1", 1)]
    [InlineData("90.00:00:00", 90)]
    [InlineData("36500", 36_500)]
    public void A_deployment_sets_how_long_events_are_kept(string value, int days)
    {
        Assert.Equal(TimeSpan.FromDays(days), SettingsWith(new() { ["AuditRetention"] = value }).Retention);
    }

    [Theory]
    [InlineData("-365")]
    [InlineData("0")]
    [InlineData("23:59:59")]
    [InlineData("36500.00:00:01")]
    public void A_retention_out_of_its_range_stops_startup(string value)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => SettingsWith(new() { ["AuditRetention"] = value }));

        Assert.StartsWith("AuthServer:AuditRetention must be", exception.Message);
    }

    [Fact]
    public async Task Only_events_older_than_the_retention_are_deleted()
    {
        var retention = TimeSpan.FromDays(30);
        var audit = new FakeAudit();
        audit.Events.AddRange([EventAged(retention + TimeSpan.FromSeconds(1)), EventAged(retention), EventAged(TimeSpan.Zero)]);

        Assert.Equal(1, await RetentionOf(audit, retention).DeleteExpiredAsync(Cancellation));

        Assert.Equal([Now - retention, Now], audit.Events.Select(e => e.OccurredAt));
    }

    // The longest retention still reaches a date that exists.
    [Fact]
    public async Task The_longest_retention_deletes_nothing_yet()
    {
        var audit = new FakeAudit();
        audit.Events.Add(EventAged(TimeSpan.FromDays(3650)));

        Assert.Equal(0, await RetentionOf(audit, AuditSettings.MaxRetention).DeleteExpiredAsync(Cancellation));
    }

    [Fact]
    public async Task More_events_than_a_batch_go_in_one_sweep()
    {
        var audit = new FakeAudit();
        audit.Events.AddRange(Enumerable.Range(0, (2 * AuditRetentionService.BatchSize) + 1).Select(_ => EventAged(TimeSpan.FromDays(2))));
        audit.Events.Add(EventAged(TimeSpan.Zero));

        Assert.Equal((2 * AuditRetentionService.BatchSize) + 1, await RetentionOf(audit, TimeSpan.FromDays(1)).DeleteExpiredAsync(Cancellation));

        Assert.Single(audit.Events);
    }

    [Fact]
    public async Task A_tenant_whose_sweep_fails_doesn_t_stop_the_others()
    {
        var (first, failing, last) = (TenantNamed("first"), TenantNamed("failing"), TenantNamed("last"));
        last.Status = TenantStatus.Suspended;
        var swept = new List<Guid>();
        var services = new ServiceCollection();
        services.AddScoped<TenantContext>();
        services.AddSingleton<ITenantStore>(new Tenants(first, failing, last));
        services.AddScoped<IAuditStore>(provider =>
            new SweptStore(provider.GetRequiredService<TenantContext>(), failing.Id, swept));
        services.AddSingleton(TimeProvider.System);
        services.AddOptions<AuditSettings>();
        services.AddScoped<AuditRetentionService>();
        await using var provider = services.BuildServiceProvider(validateScopes: true);
        using var sweeper = new AuditSweeper(
            provider.GetRequiredService<IServiceScopeFactory>(), TimeProvider.System, NullLogger<AuditSweeper>.Instance);

        await sweeper.SweepAsync(Cancellation);

        Assert.Equal([first.Id, last.Id], swept);
    }

    private static AuditEvent EventAged(TimeSpan age) => new() { OccurredAt = Now - age, Action = AuditActions.UserSignedIn };

    private static AuditRetentionService RetentionOf(FakeAudit audit, TimeSpan retention) =>
        new(audit, Options.Create(new AuditSettings { Retention = retention }), new FixedTime());

    private static Tenant TenantNamed(string slug) => new() { Slug = slug, DisplayName = slug };

    private static AuditSettings SettingsWith(Dictionary<string, string?> values)
    {
        values["Credentials:Mode"] = "Ephemeral";
        var services = new ServiceCollection();
        services.AddAuthServer(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<AuditSettings>>().Value;
    }

    private sealed class FixedTime : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => Now;
    }

    private sealed class SweptStore(TenantContext tenant, Guid failing, List<Guid> swept) : IAuditStore
    {
        public Task AddAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<AuditEvent>> ListAsync(AuditQuery query, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<int> DeleteBeforeAsync(DateTimeOffset cutoff, int limit, CancellationToken cancellationToken = default)
        {
            if (tenant.Current!.Id == failing)
                throw new InvalidOperationException("The database is unavailable.");
            swept.Add(tenant.Current.Id);
            return Task.FromResult(0);
        }
    }

    private sealed class Tenants(params Tenant[] tenants) : ITenantStore
    {
        public Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default) => Task.FromResult<IReadOnlyList<Tenant>>(tenants);

        public Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<Tenant>> ListPageAsync(Guid? after, int count, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task ChangeSettingsAsync(Guid id, Func<Tenant, bool> change, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
