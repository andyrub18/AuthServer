using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

namespace AuthServer.AspNetCore.Audit;

/// <summary>
/// Deletes the audit events whose retention ended (ADR-0006), soon after the server starts and then every hour, tenant by tenant:
/// row-level security shows it one tenant at a time. Suspended tenants too, since their events hold IP addresses like the others'. Instances may sweep at the same time: what one
/// deletes, the others no longer find.
/// </summary>
internal sealed partial class AuditSweeper(IServiceScopeFactory scopes, TimeProvider timeProvider, ILogger<AuditSweeper> logger) : BackgroundService
{
    /// <summary>
    /// After the start's own work, and soon enough for an app whose host stops it when nobody uses it: waiting the whole interval,
    /// such an app would never sweep.
    /// </summary>
    public static readonly TimeSpan FirstSweep = TimeSpan.FromMinutes(5);

    public static readonly TimeSpan Interval = TimeSpan.FromHours(1);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        try
        {
            await Task.Delay(FirstSweep, timeProvider, stoppingToken);
            using var timer = new PeriodicTimer(Interval, timeProvider);
            do
                await SweepAsync(stoppingToken);
            while (await timer.WaitForNextTickAsync(stoppingToken));
        }
        catch (Exception) when (stoppingToken.IsCancellationRequested)
        {
            // Stopping: the next sweep goes on from here.
        }
    }

    /// <summary>One sweep of every tenant. Throws only when stopping: a failure is logged, and the next sweep tries again.</summary>
    internal async Task SweepAsync(CancellationToken stoppingToken)
    {
        IReadOnlyList<Tenant> tenants;
        try
        {
            await using var scope = scopes.CreateAsyncScope();
            tenants = await scope.ServiceProvider.GetRequiredService<ITenantStore>().ListAsync(stoppingToken);
        }
        catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
        {
            SweepFailed(logger, exception);
            return;
        }

        foreach (var tenant in tenants)
            await SweepAsync(tenant, stoppingToken);
    }

    private async Task SweepAsync(Tenant tenant, CancellationToken stoppingToken)
    {
        try
        {
            await using var scope = scopes.CreateAsyncScope();

            // The tenant first: the query filter and row-level security take it from the scope.
            scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(tenant));
            var deleted = await scope.ServiceProvider.GetRequiredService<AuditRetentionService>().DeleteExpiredAsync(stoppingToken);
            if (deleted > 0)
                Swept(logger, deleted, tenant.Id);
        }
        catch (Exception exception) when (!stoppingToken.IsCancellationRequested)
        {
            // One tenant's failure mustn't keep the others' events past their time.
            TenantSweepFailed(logger, tenant.Id, exception);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "Deleted {Count} audit events past their retention in tenant {TenantId}.")]
    private static partial void Swept(ILogger logger, int count, Guid tenantId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Deleting the audit events past their retention in tenant {TenantId} failed. The next sweep tries again.")]
    private static partial void TenantSweepFailed(ILogger logger, Guid tenantId, Exception exception);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The sweep of audit events couldn't list the tenants. The next one tries again.")]
    private static partial void SweepFailed(ILogger logger, Exception exception);
}
