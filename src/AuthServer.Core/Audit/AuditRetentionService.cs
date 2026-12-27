using Microsoft.Extensions.Options;

namespace AuthServer.Core.Audit;

public sealed class AuditSettings
{
    public static readonly TimeSpan DefaultRetention = TimeSpan.FromDays(365);

    /// <summary>A shorter one is taken for a mistake, such as an hour written for a day: it would delete the trail as it's written.</summary>
    public static readonly TimeSpan MinRetention = TimeSpan.FromDays(1);

    /// <summary>A hundred years: for a deployment that keeps everything.</summary>
    public static readonly TimeSpan MaxRetention = TimeSpan.FromDays(36_500);

    /// <summary>How long an event is kept.</summary>
    public TimeSpan Retention { get; set; } = DefaultRetention;
}

/// <summary>
/// Deletes the current tenant's audit events once their retention ends (ADR-0006). Apart from <see cref="AuditService"/>, so what
/// records events can't delete them. The database lets nothing younger go.
/// </summary>
public sealed class AuditRetentionService(IAuditStore store, IOptions<AuditSettings> settings, TimeProvider timeProvider)
{
    /// <summary>How many events one transaction deletes: a first sweep of a long-lived tenant takes many short ones, not a long one.</summary>
    public const int BatchSize = 5000;

    /// <summary>Deletes every event older than the retention, and returns how many. Stopped halfway, the next call goes on from there.</summary>
    public async Task<int> DeleteExpiredAsync(CancellationToken cancellationToken = default)
    {
        var cutoff = timeProvider.GetUtcNow() - settings.Value.Retention;
        var total = 0;
        int deleted;
        do
        {
            deleted = await store.DeleteBeforeAsync(cutoff, BatchSize, cancellationToken);
            total += deleted;
        }
        while (deleted == BatchSize);

        return total;
    }
}
