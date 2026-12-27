using System.Security.Claims;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.Tenancy;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using OpenIddict.Abstractions;

namespace AuthServer.Tests;

/// <summary>ADR-0029: which lifetimes count for a tenant, their rules, and how long a user's tokens last by them.</summary>
public sealed class LifetimesTests
{
    private static readonly DateTimeOffset SignedInAt = new(2026, 12, 27, 10, 0, 0, TimeSpan.Zero);

    private static readonly Lifetimes Defaults = Lifetimes.InEffect(tenant: null, new LifetimeSettings());

    [Fact]
    public void Without_settings_a_session_lasts_8_hours_unused_and_a_day_at_most_and_refresh_tokens_14_and_90_days()
    {
        var settings = SettingsWith([]);

        Assert.Equal((TimeSpan.FromHours(8), TimeSpan.FromDays(1)), (settings.SessionIdle, settings.SessionMax));
        Assert.Equal((TimeSpan.FromDays(14), TimeSpan.FromDays(90)), (settings.RefreshTokenIdle, settings.RefreshTokenMax));
        Assert.Equal(TimeSpan.FromHours(1), settings.AccessToken);
    }

    [Fact]
    public void Each_lifetime_has_its_own_setting()
    {
        var settings = SettingsWith(new()
        {
            ["SessionLifetime"] = "01:00:00",
            ["SessionMaxLifetime"] = "02:00:00",
            ["AccessTokenLifetime"] = "00:10:00",
            ["RefreshTokenLifetime"] = "3.00:00:00",
            ["RefreshTokenMaxLifetime"] = "4.00:00:00",
        });

        Assert.Equal((TimeSpan.FromHours(1), TimeSpan.FromHours(2)), (settings.SessionIdle, settings.SessionMax));
        Assert.Equal((TimeSpan.FromDays(3), TimeSpan.FromDays(4)), (settings.RefreshTokenIdle, settings.RefreshTokenMax));
        Assert.Equal(TimeSpan.FromMinutes(10), settings.AccessToken);
    }

    [Theory]
    [InlineData("SessionLifetime", "00:04:00")]
    [InlineData("SessionLifetime", "00:10:30")]
    [InlineData("SessionMaxLifetime", "30.00:01:00")]
    [InlineData("AccessTokenLifetime", "00:00:00")]
    [InlineData("AccessTokenLifetime", "1.00:01:00")]
    [InlineData("RefreshTokenLifetime", "-1.00:00:00")]
    [InlineData("RefreshTokenLifetime", "90.00:01:00")]
    [InlineData("RefreshTokenMaxLifetime", "365.00:01:00")]
    public void A_server_s_lifetime_out_of_its_bounds_stops_startup(string name, string value)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => SettingsWith(new() { [name] = value }));

        Assert.StartsWith($"AuthServer:{name} must be from 5 minutes to", exception.Message);
    }

    [Theory]
    [InlineData("SessionLifetime", "2.00:00:00", "AuthServer:SessionLifetime (2 days) can't be longer than AuthServer:SessionMaxLifetime (1 day).")]
    [InlineData("RefreshTokenLifetime", "00:30:00", "AuthServer:AccessTokenLifetime (1 hour) can't be longer than AuthServer:RefreshTokenLifetime (30 minutes).")]
    [InlineData("RefreshTokenMaxLifetime", "7.00:00:00", "AuthServer:RefreshTokenLifetime (14 days) can't be longer than AuthServer:RefreshTokenMaxLifetime (7 days).")]
    public void Server_s_lifetimes_that_don_t_fit_together_stop_startup(string name, string value, string problem)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => SettingsWith(new() { [name] = value }));

        Assert.Equal(problem, exception.Message);
    }

    [Fact]
    public void A_session_s_maximum_longer_than_the_refresh_tokens_stops_startup()
    {
        var exception = Assert.Throws<InvalidOperationException>(() => SettingsWith(new()
        {
            ["SessionMaxLifetime"] = "3.00:00:00",
            ["RefreshTokenLifetime"] = "2.00:00:00",
            ["RefreshTokenMaxLifetime"] = "2.00:00:00",
        }));

        Assert.Equal("AuthServer:SessionMaxLifetime (3 days) can't be longer than AuthServer:RefreshTokenMaxLifetime (2 days).", exception.Message);
    }

    [Fact]
    public void A_tenant_s_own_lifetime_counts_and_the_server_s_where_it_has_none()
    {
        var tenant = TenantWith(new() { SessionIdle = TimeSpan.FromMinutes(15), AccessToken = TimeSpan.FromMinutes(5) });

        var lifetimes = Lifetimes.InEffect(tenant, new LifetimeSettings());

        Assert.Equal(Defaults with { SessionIdle = TimeSpan.FromMinutes(15), AccessToken = TimeSpan.FromMinutes(5) }, lifetimes);
    }

    [Fact]
    public void When_the_server_s_settings_no_longer_fit_the_tenant_s_the_shorter_counts_for_both()
    {
        // The tenant chose 20 and 25 days for its sessions under a server whose refresh tokens lasted 90 days; it now says 2.
        var tenant = TenantWith(new() { SessionIdle = TimeSpan.FromDays(20), SessionMax = TimeSpan.FromDays(25) });
        var server = new LifetimeSettings
        {
            AccessToken = TimeSpan.FromHours(12),
            RefreshTokenIdle = TimeSpan.FromDays(3),
            RefreshTokenMax = TimeSpan.FromDays(2),
        };

        var lifetimes = Lifetimes.InEffect(tenant, server);

        Assert.Equal(
            new Lifetimes(TimeSpan.FromDays(2), TimeSpan.FromDays(2), TimeSpan.FromHours(12), TimeSpan.FromDays(2), TimeSpan.FromDays(2)), lifetimes);
        Assert.Equal(TimeSpan.FromHours(1), Lifetimes.InEffect(TenantWith(new() { RefreshTokenIdle = TimeSpan.FromHours(1) }), server).AccessToken);
    }

    [Fact]
    public void Tokens_last_their_lifetime_until_the_sign_in_s_maximum_comes_closer()
    {
        var early = TokenLifetimes.For(Presented(issuedAt: SignedInAt), isRefresh: true, Defaults, SignedInAt.AddDays(1));
        var late = TokenLifetimes.For(Presented(issuedAt: SignedInAt.AddDays(89)), isRefresh: true, Defaults, SignedInAt.AddDays(90).AddMinutes(-20));

        Assert.Equal(new TokenLifetimes(TimeSpan.FromHours(1), TimeSpan.FromDays(14)), early);
        Assert.Equal(new TokenLifetimes(TimeSpan.FromMinutes(20), TimeSpan.FromMinutes(20)), late);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Past_the_maximum_after_the_sign_in_there_are_no_tokens(bool isRefresh)
    {
        var justUsed = Presented(issuedAt: SignedInAt.AddDays(90));

        Assert.NotNull(TokenLifetimes.For(justUsed, isRefresh, Defaults, SignedInAt.AddDays(90).AddSeconds(-1)));
        Assert.Null(TokenLifetimes.For(justUsed, isRefresh, Defaults, SignedInAt.AddDays(90)));
    }

    [Fact]
    public void A_refresh_token_unused_for_longer_than_the_limit_of_now_gives_nothing()
    {
        var presented = Presented(issuedAt: SignedInAt.AddDays(1));
        var shorter = Defaults with { RefreshTokenIdle = TimeSpan.FromDays(2) };

        Assert.NotNull(TokenLifetimes.For(presented, isRefresh: true, shorter, SignedInAt.AddDays(3).AddSeconds(-1)));
        Assert.Null(TokenLifetimes.For(presented, isRefresh: true, shorter, SignedInAt.AddDays(3)));
    }

    [Fact]
    public void A_principal_without_its_dates_gives_nothing()
    {
        var noSignIn = new ClaimsPrincipal(new ClaimsIdentity("test")).SetCreationDate(SignedInAt);
        var noIssue = new ClaimsPrincipal(new ClaimsIdentity([AuthenticationTime.CreateClaim(SignedInAt)], "test"));

        Assert.Null(TokenLifetimes.For(noSignIn, isRefresh: true, Defaults, SignedInAt));
        Assert.Null(TokenLifetimes.For(noIssue, isRefresh: true, Defaults, SignedInAt));
    }

    private static ClaimsPrincipal Presented(DateTimeOffset issuedAt) =>
        new ClaimsPrincipal(new ClaimsIdentity([AuthenticationTime.CreateClaim(SignedInAt)], "test")).SetCreationDate(issuedAt);

    private static CurrentTenant TenantWith(TenantLifetimes own) =>
        new(Guid.CreateVersion7(), "acme", "Acme", SignUpMode.Closed) { Lifetimes = own };

    private static LifetimeSettings SettingsWith(Dictionary<string, string?> values)
    {
        values["Credentials:Mode"] = "Ephemeral";
        var services = new ServiceCollection();
        services.AddAuthServer(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<LifetimeSettings>>().Value;
    }
}
