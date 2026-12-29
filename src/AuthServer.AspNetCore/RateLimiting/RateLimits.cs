using System.Threading.RateLimiting;
using AuthServer.Core.Audit;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.RateLimiting;

/// <summary>
/// The counters behind ADR-0023's limits, in this instance's memory: with several instances each counts on its own, and a restart
/// starts them again. The framework drops the keys that go idle. What a request does with them is <see cref="RequestLimits"/>'.
/// </summary>
internal sealed class RateLimits : IDisposable
{
    /// <summary>How many password and code checks can wait for their turn, for one IP address.</summary>
    public const int MaxWaiting = 100;

    /// <summary>For what is recorded without a budget's window: a full queue, and a directory that can't be reached.</summary>
    private static readonly TimeSpan DefaultWindow = TimeSpan.FromMinutes(15);

    private readonly PartitionedRateLimiter<PlaceKey>? _places;
    private readonly PartitionedRateLimiter<RefusalKey> _events;
    private int _warnedOfNoAddress;
    private int _warnedOfProxy;

    public RateLimits(IOptions<AuthServerOptions> options)
    {
        var settings = options.Value.RateLimits;
        // Its failures are counted once checked, so as many as run at the same moment can go past it: here, and at directories.
        var checksAtOnce = settings.ChecksAtOncePerIp > 0 ? settings.ChecksAtOncePerIp : RateLimitOptions.MaxChecksAtOnce;
        FailedSignIns = new Budget(AuditReasons.FailedSignIns, settings.FailedSignInsPerIp, overdraft: 2 * checksAtOnce);
        SignIns = new Budget(AuditReasons.SignIns, settings.SignInsPerEmail);
        EmailRequests = new Budget(AuditReasons.EmailRequests, settings.EmailRequestsPerIp);
        ClientRequests = new Budget(AuditReasons.ClientRequests, settings.RequestsPerServiceClient);

        if (settings.ChecksAtOncePerIp > 0)
        {
            var places = new ConcurrencyLimiterOptions
            {
                PermitLimit = settings.ChecksAtOncePerIp,
                QueueLimit = MaxWaiting,
                QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
            };
            _places = PartitionedRateLimiter.Create<PlaceKey, PlaceKey>(key => RateLimitPartition.GetConcurrencyLimiter(key, _ => places));
        }

        _events = PartitionedRateLimiter.Create<RefusalKey, RefusalKey>(key =>
            RateLimitPartition.GetTokenBucketLimiter(key, refusal => Bucket(1, refusal.Window)));
    }

    /// <summary>Whether password and code checks wait for a place.</summary>
    public bool HasPlaces => _places is not null;

    /// <summary>By IP address.</summary>
    public Budget FailedSignIns { get; }

    /// <summary>By tenant and typed email address.</summary>
    public Budget SignIns { get; }

    /// <summary>By IP address.</summary>
    public Budget EmailRequests { get; }

    /// <summary>By tenant and service client.</summary>
    public Budget ClientRequests { get; }

    /// <summary>
    /// Waits for one of the IP address's places to check a password or a code; dispose the lease to free it. A lease that isn't
    /// acquired means too many are waiting already. Null when the limit is off.
    /// </summary>
    /// <param name="atDirectory">For a password that a tenant's directory checks: as many places, apart from the others.</param>
    public async ValueTask<RateLimitLease?> TakePlaceAsync(string ip, bool atDirectory, CancellationToken cancellationToken) =>
        _places is null ? null : await _places.AcquireAsync(new PlaceKey(ip, atDirectory), 1, cancellationToken);

    /// <summary>
    /// Whether to record this refusal: the first one per limit, key, tenant and window. An attack that goes on past a limit then
    /// writes one event per window, not one per attempt.
    /// </summary>
    public bool IsFirstRefusal(string limit, string key, Guid? tenantId)
    {
        Budget[] budgets = [FailedSignIns, SignIns, EmailRequests, ClientRequests];
        var window = budgets.FirstOrDefault(budget => budget.Code == limit)?.Window ?? DefaultWindow;
        using var lease = _events.AttemptAcquire(new RefusalKey(limit, key, tenantId, window));
        return lease.IsAcquired;
    }

    /// <summary>True once in the server's life: the warning would otherwise come with every request.</summary>
    public bool IsFirstWithoutAddress() => Interlocked.Exchange(ref _warnedOfNoAddress, 1) == 0;

    /// <inheritdoc cref="IsFirstWithoutAddress"/>
    public bool IsFirstBehindUnnamedProxy() => Interlocked.Exchange(ref _warnedOfProxy, 1) == 0;

    public void Dispose()
    {
        FailedSignIns.Dispose();
        SignIns.Dispose();
        EmailRequests.Dispose();
        ClientRequests.Dispose();
        _places?.Dispose();
        _events.Dispose();
    }

    // Full at first, then one more each refill.
    private static TokenBucketRateLimiterOptions Bucket(int permits, TimeSpan refill) =>
        new() { TokenLimit = permits, TokensPerPeriod = 1, ReplenishmentPeriod = refill, QueueLimit = 0 };

    private readonly record struct PlaceKey(string Ip, bool AtDirectory);

    private readonly record struct RefusalKey(string Limit, string Key, Guid? TenantId, TimeSpan Window);

    /// <summary>One <see cref="RateLimit"/>'s counters, by key. A limit that's off is never spent.</summary>
    public sealed class Budget : IDisposable
    {
        private readonly PartitionedRateLimiter<string>? _limiter;
        private readonly int _overdraft;

        /// <param name="overdraft">
        /// For a budget looked at before the work and taken from after it: how many can be taken past its end by work that was already
        /// under way. They are paid back, at the budget's own pace, before it allows one more. Without that, each attempt refilled
        /// would let through everyone who looks at the same moment, for as long as they keep coming: 41 failures in 20 seconds, for a
        /// budget of 12 (measured with 4 places).
        /// </param>
        public Budget(string code, RateLimit limit, int overdraft = 0)
        {
            Code = code;
            _overdraft = overdraft;
            Window = limit.Window;
            if (limit.Permits == 0)
                return;

            var refill = limit.Window / limit.Permits;
            RetryAfter = refill;
            _limiter = PartitionedRateLimiter.Create<string, string>(key =>
                RateLimitPartition.GetTokenBucketLimiter(key, _ => Bucket(limit.Permits + overdraft, refill)));
        }

        /// <summary>The limit's name in audit events: one of <see cref="AuditReasons"/>.</summary>
        public string Code { get; }

        public TimeSpan Window { get; }

        /// <summary>How long until a spent budget allows one more, at the earliest: an overdraft is paid back first.</summary>
        public TimeSpan RetryAfter { get; }

        public bool IsOn => _limiter is not null;

        /// <summary>
        /// Whether nothing is left for <paramref name="key"/>, taking nothing. Read from the statistics: asking the limiter for zero
        /// permits, as its documentation suggests, says yes when less than one is left, and let 312 attempts past a budget of 100
        /// (measured on 10.0.16, ADR-0023).
        /// </summary>
        public bool IsSpent(string key) => _limiter?.GetStatistics(key) is { } statistics && statistics.CurrentAvailablePermits <= _overdraft;

        /// <summary>Takes one, if there's one left, the overdraft included.</summary>
        public bool TryTake(string key)
        {
            if (_limiter is null)
                return true;
            using var lease = _limiter.AttemptAcquire(key);
            return lease.IsAcquired;
        }

        public void Dispose() => _limiter?.Dispose();
    }
}
