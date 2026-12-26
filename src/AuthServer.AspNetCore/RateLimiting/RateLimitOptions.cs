namespace AuthServer.AspNetCore;

/// <summary>
/// How often the server lets one client address, one typed email address or one service client try (ADR-0023). The server's, not a
/// tenant's, and counted by each instance on its own. Lockout, counted in the database, comes on top.
/// </summary>
public sealed class RateLimitOptions
{
    /// <summary>Failed sign-ins, passwords and codes, from one IP address, in all tenants together.</summary>
    public RateLimit FailedSignInsPerIp { get; set; } = new() { Permits = 100, Window = TimeSpan.FromMinutes(15) };

    /// <summary>Password and code checks running at the same moment for one IP address; others wait their turn. Zero turns it off.</summary>
    public int ChecksAtOncePerIp { get; set; } = 4;

    /// <summary>Sign-in attempts, right or wrong, for one typed email address in one tenant, whether or not it has an account.</summary>
    public RateLimit SignInsPerEmail { get; set; } = new() { Permits = 30, Window = TimeSpan.FromMinutes(5) };

    /// <summary>"Forgot password" and registration forms from one IP address, in all tenants together: each may send an email.</summary>
    public RateLimit EmailRequestsPerIp { get; set; } = new() { Permits = 30, Window = TimeSpan.FromMinutes(15) };

    /// <summary>One service client's admin API requests and client credentials tokens.</summary>
    public RateLimit RequestsPerServiceClient { get; set; } = new() { Permits = 1200, Window = TimeSpan.FromMinutes(1) };

    /// <summary>What's wrong with these settings, naming the first wrong one; null when they're fine.</summary>
    internal string? Problem()
    {
        foreach (var (name, limit) in new[]
                 {
                     (nameof(FailedSignInsPerIp), FailedSignInsPerIp),
                     (nameof(SignInsPerEmail), SignInsPerEmail),
                     (nameof(EmailRequestsPerIp), EmailRequestsPerIp),
                     (nameof(RequestsPerServiceClient), RequestsPerServiceClient),
                 })
        {
            if (limit.Permits is < 0 or > RateLimit.MaxPermits)
                return $"AuthServer:RateLimits:{name}:Permits must be from 0 (off) to {RateLimit.MaxPermits}.";
            if (limit.Window < TimeSpan.FromSeconds(1) || limit.Window > TimeSpan.FromDays(1))
                return $"AuthServer:RateLimits:{name}:Window must be from 1 second to 1 day.";
        }

        return ChecksAtOncePerIp is < 0 or > MaxChecksAtOnce
            ? $"AuthServer:RateLimits:{nameof(ChecksAtOncePerIp)} must be from 0 (off) to {MaxChecksAtOnce}."
            : null;
    }

    internal const int MaxChecksAtOnce = 1000;
}

/// <summary>
/// <see cref="Permits"/> per <see cref="Window"/>: that many at once, then refilled evenly. 100 per 15 minutes gives one more every
/// 9 seconds.
/// </summary>
public sealed class RateLimit
{
    internal const int MaxPermits = 1_000_000;

    /// <summary>Zero turns the limit off.</summary>
    public int Permits { get; set; }

    public TimeSpan Window { get; set; }
}
