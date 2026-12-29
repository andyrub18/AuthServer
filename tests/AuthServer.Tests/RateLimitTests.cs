using System.Net;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.RateLimiting;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.Tests;

/// <summary>ADR-0023's settings, what an IP address counts by, and the counters.</summary>
public sealed class RateLimitTests
{
    [Fact]
    public void The_defaults_are_the_decided_ones()
    {
        var limits = SettingsWith([]);

        Assert.Equal((100, TimeSpan.FromMinutes(15)), (limits.FailedSignInsPerIp.Permits, limits.FailedSignInsPerIp.Window));
        Assert.Equal(4, limits.ChecksAtOncePerIp);
        Assert.Equal((30, TimeSpan.FromMinutes(5)), (limits.SignInsPerEmail.Permits, limits.SignInsPerEmail.Window));
        Assert.Equal((30, TimeSpan.FromMinutes(15)), (limits.EmailRequestsPerIp.Permits, limits.EmailRequestsPerIp.Window));
        Assert.Equal((1200, TimeSpan.FromMinutes(1)), (limits.RequestsPerServiceClient.Permits, limits.RequestsPerServiceClient.Window));
    }

    [Fact]
    public void Setting_the_permits_alone_keeps_the_window()
    {
        var limit = SettingsWith(new() { ["RateLimits:FailedSignInsPerIp:Permits"] = "500" }).FailedSignInsPerIp;

        Assert.Equal((500, TimeSpan.FromMinutes(15)), (limit.Permits, limit.Window));
    }

    [Theory]
    [InlineData("FailedSignInsPerIp:Permits", "-1")]
    [InlineData("SignInsPerEmail:Permits", "1000001")]
    [InlineData("EmailRequestsPerIp:Window", "00:00:00")]
    [InlineData("RequestsPerServiceClient:Window", "1.00:00:01")]
    [InlineData("ChecksAtOncePerIp", "-1")]
    [InlineData("ChecksAtOncePerIp", "1001")]
    public void A_setting_out_of_its_range_stops_startup(string name, string value)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => SettingsWith(new() { [$"RateLimits:{name}"] = value }));

        Assert.StartsWith($"AuthServer:RateLimits:{name} must be", exception.Message);
    }

    [Theory]
    [InlineData("203.0.113.10", "203.0.113.10", true)]
    [InlineData("203.0.113.10", "::ffff:203.0.113.10", true)]
    [InlineData("203.0.113.10", "203.0.113.11", false)]
    [InlineData("2001:db8:1:1::1", "2001:db8:1:1:ffff:ffff:ffff:ffff", true)]
    [InlineData("2001:db8:1:1::1", "2001:db8:1:2::1", false)]
    [InlineData("fe80::1%3", "fe80::1%4", true)]
    public void An_ipv4_address_counts_whole_and_an_ipv6_one_by_its_network(string one, string other, bool together)
    {
        Assert.Equal(together, ClientIp.KeyOf(IPAddress.Parse(one)) == ClientIp.KeyOf(IPAddress.Parse(other)));
    }

    [Fact]
    public void A_budget_is_spent_per_key_and_looking_at_it_takes_nothing()
    {
        using var budget = new RateLimits.Budget("test", new RateLimit { Permits = 2, Window = TimeSpan.FromHours(1) });

        for (var look = 0; look < 5; look++)
            Assert.False(budget.IsSpent("a"));
        Assert.True(budget.TryTake("a"));
        Assert.True(budget.TryTake("a"));

        Assert.False(budget.TryTake("a"));
        Assert.True(budget.IsSpent("a"));
        Assert.False(budget.IsSpent("b"));
        Assert.Equal(TimeSpan.FromMinutes(30), budget.RetryAfter);
    }

    // What failed at the same moment as the last one allowed: counted, and paid back before the budget allows one more.
    [Fact]
    public async Task What_goes_past_a_budget_is_paid_back_before_it_allows_more()
    {
        using var budget = new RateLimits.Budget("test", new RateLimit { Permits = 4, Window = TimeSpan.FromSeconds(4) }, overdraft: 3);
        for (var i = 0; i < 4; i++)
        {
            Assert.False(budget.IsSpent("a"));
            Assert.True(budget.TryTake("a"));
        }

        Assert.True(budget.IsSpent("a"));
        for (var i = 0; i < 3; i++)
            Assert.True(budget.TryTake("a"));

        // One comes back each second: after two, the budget still owes one.
        await Task.Delay(TimeSpan.FromSeconds(2.2), TestContext.Current.CancellationToken);
        Assert.True(budget.IsSpent("a"));
        await Task.Delay(TimeSpan.FromSeconds(2.2), TestContext.Current.CancellationToken);
        Assert.False(budget.IsSpent("a"));
    }

    [Theory]
    // The passwords checked here, and as many at directories (ADR-0035).
    [InlineData(4, 8)]
    [InlineData(0, 2000)]
    public void As_many_failures_as_can_run_at_once_are_counted_past_the_budget(int checksAtOnce, int counted)
    {
        var options = new AuthServerOptions();
        options.RateLimits.ChecksAtOncePerIp = checksAtOnce;
        options.RateLimits.FailedSignInsPerIp = new RateLimit { Permits = 1, Window = TimeSpan.FromDays(1) };
        using var limits = new RateLimits(Options.Create(options));

        Assert.True(limits.FailedSignIns.TryTake("a"));
        Assert.True(limits.FailedSignIns.IsSpent("a"));

        Assert.Equal(counted, Enumerable.Range(0, counted + 10).Count(_ => limits.FailedSignIns.TryTake("a")));
    }

    [Fact]
    public async Task Directories_passwords_have_places_of_their_own()
    {
        var options = new AuthServerOptions();
        options.RateLimits.ChecksAtOncePerIp = 1;
        using var limits = new RateLimits(Options.Create(options));
        var cancellation = TestContext.Current.CancellationToken;

        using var atDirectory = await limits.TakePlaceAsync("a", atDirectory: true, cancellation);
        using var here = await limits.TakePlaceAsync("a", atDirectory: false, cancellation);
        var second = limits.TakePlaceAsync("a", atDirectory: true, cancellation).AsTask();

        Assert.True(atDirectory!.IsAcquired);
        Assert.True(here!.IsAcquired);
        Assert.False(second.IsCompleted);
        atDirectory.Dispose();
        using var next = await second;
        Assert.True(next!.IsAcquired);
    }

    [Fact]
    public void Identitys_own_code_sign_in_tells_a_limit_from_a_wrong_code()
    {
        Assert.True(AuthServerSignInManager.IsRateLimited(AuthServerSignInManager.ToIdentityResult(SecondStep.RateLimited)));
        Assert.False(AuthServerSignInManager.IsRateLimited(AuthServerSignInManager.ToIdentityResult(SecondStep.Wrong)));
    }

    [Fact]
    public void A_limit_of_zero_is_off()
    {
        using var budget = new RateLimits.Budget("test", new RateLimit { Permits = 0, Window = TimeSpan.FromMinutes(1) });

        for (var i = 0; i < 1000; i++)
            Assert.True(budget.TryTake("a"));
        Assert.False(budget.IsSpent("a"));
        Assert.False(budget.IsOn);
    }

    // The framework's own check lets attempts through here: a token bucket refills by fractions, and asking for zero permits says yes
    // to a fraction. A budget that refills quickly shows it.
    [Fact]
    public async Task A_budget_that_is_refilling_is_spent_until_a_whole_attempt_is_back()
    {
        using var budget = new RateLimits.Budget("test", new RateLimit { Permits = 1, Window = TimeSpan.FromSeconds(1) });
        for (var round = 0; round < 30; round++)
        {
            if (!budget.IsSpent("a"))
                Assert.True(budget.TryTake("a"));
            await Task.Delay(50, TestContext.Current.CancellationToken);
        }
    }

    [Fact]
    public void A_refusal_is_recorded_once_per_limit_key_and_tenant()
    {
        using var limits = new RateLimits(Options.Create(new AuthServerOptions()));
        var (one, other) = (Guid.CreateVersion7(), Guid.CreateVersion7());

        Assert.True(limits.IsFirstRefusal("failed_sign_ins", "a", one));
        Assert.False(limits.IsFirstRefusal("failed_sign_ins", "a", one));
        Assert.True(limits.IsFirstRefusal("failed_sign_ins", "b", one));
        Assert.True(limits.IsFirstRefusal("failed_sign_ins", "a", other));
        Assert.True(limits.IsFirstRefusal("email_requests", "a", one));
    }

    private static RateLimitOptions SettingsWith(Dictionary<string, string?> values)
    {
        values["Credentials:Mode"] = "Ephemeral";
        values["PublicOrigin"] = "https://id.example.com";
        var services = new ServiceCollection();
        services.AddSingleton<Microsoft.Extensions.Hosting.IHostEnvironment>(new Microsoft.Extensions.Hosting.Internal.HostingEnvironment { EnvironmentName = "Testing" });
        services.AddAuthServer(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<AuthServerOptions>>().Value.RateLimits;
    }
}
