using System.Net;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.Logging;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0023: which IP address a request counts by. An IPv6 address counts by its network; behind a proxy, the settings must name it, or
/// every user counts as the proxy, and the server warns.
/// </summary>
public sealed class ClientAddressLimitTests(AuthServerFactory factory)
{
    private const string Wrong = "Not-my-Passw0rd";
    private const string Attacker = "198.51.100.1";
    private const string Elsewhere = "198.51.100.2";
    private const string OuterProxy = "192.0.2.7";
    private const string ProxyWarning = "each in ForwardedHeaders:KnownProxies";

    [Fact]
    public async Task Addresses_in_one_ipv6_network_share_a_budget()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var first = AuthServerFactory.CreateBrowser(factory.OneFailure, "2001:db8:1:1::1");
        using var neighbor = AuthServerFactory.CreateBrowser(factory.OneFailure, "2001:db8:1:1:ffff::2");
        using var stranger = AuthServerFactory.CreateBrowser(factory.OneFailure, "2001:db8:1:2::1");

        await first.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);

        await Limits.AssertLimitedAsync(await neighbor.TypePasswordAsync(factory.Tenant, user.Email!));
        Assert.Equal(HttpStatusCode.Redirect, (await stranger.TypePasswordAsync(factory.Tenant, user.Email!)).StatusCode);
    }

    [Fact]
    public async Task Behind_a_named_proxy_each_client_has_its_own_budget()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await using var server = factory.WithLimits([("FailedSignInsPerIp:Permits", "1")],
            settings: ("ForwardedHeaders:KnownProxies:0", AuthServerFactory.ClientAddress.ToString()));
        using var attacker = AuthServerFactory.CreateBrowser(server);
        attacker.Http.DefaultRequestHeaders.Add("X-Forwarded-For", Attacker);
        using var neighbor = AuthServerFactory.CreateBrowser(server);
        neighbor.Http.DefaultRequestHeaders.Add("X-Forwarded-For", Elsewhere);

        await attacker.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);

        await Limits.AssertLimitedAsync(await attacker.TypePasswordAsync(factory.Tenant, user.Email!));
        Assert.Equal(HttpStatusCode.Redirect, (await neighbor.TypePasswordAsync(factory.Tenant, user.Email!)).StatusCode);
    }

    [Fact]
    public async Task Behind_two_named_proxies_each_client_has_its_own_budget_once_the_limit_says_two()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var logs = new CapturingLoggerProvider();
        await using var server = LoggingTo(logs, BehindTwoProxies(("ForwardedHeaders:ForwardLimit", "2")));
        using var attacker = AuthServerFactory.CreateBrowser(server);
        attacker.Http.DefaultRequestHeaders.Add("X-Forwarded-For", $"{Attacker}, {OuterProxy}");
        using var neighbor = AuthServerFactory.CreateBrowser(server);
        neighbor.Http.DefaultRequestHeaders.Add("X-Forwarded-For", $"{Elsewhere}, {OuterProxy}");

        await attacker.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);

        await Limits.AssertLimitedAsync(await attacker.TypePasswordAsync(factory.Tenant, user.Email!));
        Assert.Equal(HttpStatusCode.Redirect, (await neighbor.TypePasswordAsync(factory.Tenant, user.Email!)).StatusCode);
        Assert.Equal(0, logs.Count(ProxyWarning));
    }

    // ASP.NET Core applies one address by default: the outer proxy's, which every client then shares.
    [Theory]
    [InlineData("ForwardedHeaders:KnownProxies:1", OuterProxy)]
    [InlineData("ForwardedHeaders:KnownNetworks:0", "192.0.2.0/24")]
    public async Task Behind_more_proxies_than_the_limit_says_the_server_warns_once(string setting, string value)
    {
        var logs = new CapturingLoggerProvider();
        await using var server = LoggingTo(logs, factory.WithLimits([("FailedSignInsPerIp:Permits", "50")],
            settings: [("ForwardedHeaders:KnownProxies:0", AuthServerFactory.ClientAddress.ToString()), (setting, value)]));
        using var browser = AuthServerFactory.CreateBrowser(server);
        browser.Http.DefaultRequestHeaders.Add("X-Forwarded-For", $"{Attacker}, {OuterProxy}");

        for (var attempt = 0; attempt < 2; attempt++)
            await browser.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);

        Assert.Equal(1, logs.Count(ProxyWarning));
    }

    // A proxy adds the address it sees after whatever the client sent.
    [Fact]
    public async Task An_address_a_client_writes_itself_changes_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var logs = new CapturingLoggerProvider();
        await using var server = LoggingTo(logs, BehindTwoProxies());
        using var attacker = AuthServerFactory.CreateBrowser(server);
        attacker.Http.DefaultRequestHeaders.Add("X-Forwarded-For", $"{Elsewhere}, {Attacker}");
        await attacker.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);
        attacker.Http.DefaultRequestHeaders.Remove("X-Forwarded-For");
        attacker.Http.DefaultRequestHeaders.Add("X-Forwarded-For", $"198.51.100.3, {Attacker}");

        await Limits.AssertLimitedAsync(await attacker.TypePasswordAsync(factory.Tenant, user.Email!));

        Assert.Equal(0, logs.Count(ProxyWarning));
    }

    [Fact]
    public async Task Behind_a_proxy_no_one_named_the_server_warns_once_and_logs_no_address()
    {
        const string forwarded = "198.51.100.77";
        var logs = new CapturingLoggerProvider();
        await using var server = LoggingTo(logs, factory.WithLimits([("FailedSignInsPerIp:Permits", "50")]));
        using var browser = AuthServerFactory.CreateBrowser(server);
        browser.Http.DefaultRequestHeaders.Add("X-Forwarded-For", forwarded);

        for (var attempt = 0; attempt < 3; attempt++)
            await browser.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);

        Assert.Equal(1, logs.Count(ProxyWarning));
        Assert.False(logs.Contains(forwarded));
    }

    [Fact]
    public async Task Without_an_ip_address_only_the_limits_per_address_are_off()
    {
        var logs = new CapturingLoggerProvider();
        await using var server = LoggingTo(logs, factory.WithLimits(
            [("FailedSignInsPerIp:Permits", "1"), ("ChecksAtOncePerIp", "1"), ("SignInsPerEmail:Permits", "2")]));
        using var browser = AuthServerFactory.CreateBrowser(server, AuthServerFactory.NoAddress);
        var email = Limits.Nobody;

        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, email, Wrong));
        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(factory.Tenant, email, Wrong));

        await Limits.AssertLimitedAsync(await browser.TypePasswordAsync(factory.Tenant, email, Wrong));
        Assert.Equal(1, logs.Count("has no IP address"));

        // One warning doesn't hide the other.
        using var forwarded = AuthServerFactory.CreateBrowser(server);
        forwarded.Http.DefaultRequestHeaders.Add("X-Forwarded-For", Elsewhere);
        await forwarded.TypePasswordAsync(factory.Tenant, Limits.Nobody, Wrong);
        Assert.Equal(1, logs.Count(ProxyWarning));
    }

    private WebApplicationFactory<Program> BehindTwoProxies(params (string Name, string Value)[] settings) =>
        factory.WithLimits([("FailedSignInsPerIp:Permits", "1")], settings:
        [
            ("ForwardedHeaders:KnownProxies:0", AuthServerFactory.ClientAddress.ToString()),
            ("ForwardedHeaders:KnownProxies:1", OuterProxy),
            .. settings,
        ]);

    private static WebApplicationFactory<Program> LoggingTo(CapturingLoggerProvider logs, WebApplicationFactory<Program> server) =>
        server.WithWebHostBuilder(builder => builder.ConfigureLogging(logging => logging.AddProvider(logs)));
}
