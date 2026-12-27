using AuthServer.Core.Localization;

namespace AuthServer.Core.Tenancy;

/// <summary>The server's lifetimes (ADR-0029), for every tenant that doesn't set its own.</summary>
public sealed class LifetimeSettings
{
    /// <summary>How long a session lasts without being used.</summary>
    public TimeSpan SessionIdle { get; set; } = TimeSpan.FromHours(8);

    /// <summary>How long a session lasts at most, from its sign-in, however much it's used.</summary>
    public TimeSpan SessionMax { get; set; } = TimeSpan.FromDays(1);

    /// <summary>How long an access token lasts, a user's or a service client's.</summary>
    public TimeSpan AccessToken { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long a refresh token lasts without being used: each use gives a new one.</summary>
    public TimeSpan RefreshTokenIdle { get; set; } = TimeSpan.FromDays(14);

    /// <summary>How long an app can go on with refresh tokens, from the user's sign-in, before the user must sign in again.</summary>
    public TimeSpan RefreshTokenMax { get; set; } = TimeSpan.FromDays(90);

    /// <summary>What breaks the rules of <see cref="Lifetimes.Validate"/>, naming each setting as the configuration does; empty when nothing does.</summary>
    public IReadOnlyList<string> Problems(LifetimeNames names) => Lifetimes.Of(new TenantLifetimes(), this).Validate(names);
}

/// <summary>A tenant's own lifetimes (ADR-0029), within <see cref="Lifetimes"/>' bounds. Null: the server's counts.</summary>
public sealed record TenantLifetimes
{
    /// <inheritdoc cref="LifetimeSettings.SessionIdle"/>
    public TimeSpan? SessionIdle { get; init; }

    /// <inheritdoc cref="LifetimeSettings.SessionMax"/>
    public TimeSpan? SessionMax { get; init; }

    /// <inheritdoc cref="LifetimeSettings.AccessToken"/>
    public TimeSpan? AccessToken { get; init; }

    /// <inheritdoc cref="LifetimeSettings.RefreshTokenIdle"/>
    public TimeSpan? RefreshTokenIdle { get; init; }

    /// <inheritdoc cref="LifetimeSettings.RefreshTokenMax"/>
    public TimeSpan? RefreshTokenMax { get; init; }
}

/// <summary>What the five lifetimes are called in an error, such as "the session's maximum".</summary>
public sealed record LifetimeNames(string SessionIdle, string SessionMax, string AccessToken, string RefreshTokenIdle, string RefreshTokenMax);

/// <summary>
/// The lifetimes that count for a tenant (ADR-0029): its own, and the server's where it has none. Always read them through
/// <see cref="InEffect"/>: a tenant's value or the server's alone may not be the one that counts.
/// </summary>
public sealed record Lifetimes(TimeSpan SessionIdle, TimeSpan SessionMax, TimeSpan AccessToken, TimeSpan RefreshTokenIdle, TimeSpan RefreshTokenMax)
{
    /// <summary>The shortest value of each.</summary>
    public static readonly TimeSpan Lowest = TimeSpan.FromMinutes(5);

    /// <summary>The longest of a session's two limits.</summary>
    public static readonly TimeSpan HighestSession = TimeSpan.FromDays(30);

    /// <summary>An access token can't be recalled from an API that validates it alone.</summary>
    public static readonly TimeSpan HighestAccessToken = TimeSpan.FromDays(1);

    public static readonly TimeSpan HighestRefreshTokenIdle = TimeSpan.FromDays(90);

    public static readonly TimeSpan HighestRefreshTokenMax = TimeSpan.FromDays(365);

    /// <summary>
    /// The lifetimes that count in <paramref name="tenant"/>, or the server's without one. They always fit together: should the server's
    /// settings have changed since the tenant chose its own, the shorter of two that no longer do counts for both.
    /// </summary>
    public static Lifetimes InEffect(CurrentTenant? tenant, LifetimeSettings server)
    {
        var set = Of(tenant?.Lifetimes ?? new TenantLifetimes(), server);
        var sessionMax = Shorter(set.SessionMax, set.RefreshTokenMax);
        var refreshTokenIdle = Shorter(set.RefreshTokenIdle, set.RefreshTokenMax);
        return new(Shorter(set.SessionIdle, sessionMax), sessionMax, Shorter(set.AccessToken, refreshTokenIdle), refreshTokenIdle, set.RefreshTokenMax);
    }

    /// <summary>The tenant's own and the server's as they are set, which may not fit together: to check them.</summary>
    internal static Lifetimes Of(TenantLifetimes own, LifetimeSettings server)
    {
        ArgumentNullException.ThrowIfNull(own);
        ArgumentNullException.ThrowIfNull(server);
        return new(
            own.SessionIdle ?? server.SessionIdle, own.SessionMax ?? server.SessionMax, own.AccessToken ?? server.AccessToken,
            own.RefreshTokenIdle ?? server.RefreshTokenIdle, own.RefreshTokenMax ?? server.RefreshTokenMax);
    }

    /// <summary>
    /// What's wrong with them: each in whole minutes within its bounds, and unused limits no longer than maximums, an access token's no
    /// longer than a refresh token's, and a session's maximum no longer than the refresh tokens', which count from the same sign-in.
    /// </summary>
    internal IReadOnlyList<string> Validate(LifetimeNames names)
    {
        ArgumentNullException.ThrowIfNull(names);
        var errors = new List<string>();
        CheckBounds(SessionIdle, names.SessionIdle, HighestSession);
        CheckBounds(SessionMax, names.SessionMax, HighestSession);
        CheckBounds(AccessToken, names.AccessToken, HighestAccessToken);
        CheckBounds(RefreshTokenIdle, names.RefreshTokenIdle, HighestRefreshTokenIdle);
        CheckBounds(RefreshTokenMax, names.RefreshTokenMax, HighestRefreshTokenMax);
        if (errors.Count > 0)
            return errors;

        CheckFit(SessionIdle, names.SessionIdle, SessionMax, names.SessionMax);
        CheckFit(AccessToken, names.AccessToken, RefreshTokenIdle, names.RefreshTokenIdle);
        CheckFit(RefreshTokenIdle, names.RefreshTokenIdle, RefreshTokenMax, names.RefreshTokenMax);
        CheckFit(SessionMax, names.SessionMax, RefreshTokenMax, names.RefreshTokenMax);
        return errors;

        void CheckBounds(TimeSpan value, string name, TimeSpan highest)
        {
            if (value < Lowest || value > highest || value.Ticks % TimeSpan.TicksPerMinute != 0)
                errors.Add($"{Sentence(name)} must be from {Describe(Lowest)} to {Describe(highest)}, in whole minutes.");
        }

        void CheckFit(TimeSpan shorter, string shorterName, TimeSpan longer, string longerName)
        {
            if (shorter > longer)
                errors.Add($"{Sentence(shorterName)} ({Describe(shorter)}) can't be longer than {longerName} ({Describe(longer)}).");
        }
    }

    private static TimeSpan Shorter(TimeSpan one, TimeSpan other) => one < other ? one : other;

    private static string Describe(TimeSpan duration) => Durations.Describe(duration, Languages.English);

    private static string Sentence(string name) => char.ToUpperInvariant(name[0]) + name[1..];
}
