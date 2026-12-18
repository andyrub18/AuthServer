using AuthServer.Core.ActionTokens;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.Tests;

/// <summary>ADR-0014's settings: an email change link's lifetime and the interval between links users ask for.</summary>
public sealed class LinkSettingsTests
{
    [Fact]
    public void By_default_an_email_change_link_works_a_day_and_users_wait_five_minutes_between_links()
    {
        var settings = SettingsWith([]);

        Assert.Equal((TimeSpan.FromDays(1), TimeSpan.FromMinutes(5)), (settings.EmailChangeLifetime, settings.LinkRequestInterval));
    }

    [Fact]
    public void A_zero_interval_turns_it_off()
    {
        Assert.Equal(TimeSpan.Zero, SettingsWith(new() { ["LinkRequestInterval"] = "00:00:00" }).LinkRequestInterval);
    }

    [Theory]
    [InlineData("LinkRequestInterval", "-00:00:01")]
    [InlineData("LinkRequestInterval", "1.00:00:01")]
    [InlineData("EmailChangeLifetime", "00:00:00")]
    [InlineData("EmailChangeLifetime", "31.00:00:00")]
    public void A_setting_out_of_its_range_stops_startup(string name, string value)
    {
        var exception = Assert.Throws<InvalidOperationException>(() => SettingsWith(new() { [name] = value }));

        Assert.StartsWith($"AuthServer:{name} must be", exception.Message);
    }

    private static ActionTokenSettings SettingsWith(Dictionary<string, string?> values)
    {
        values["Credentials:Mode"] = "Ephemeral";
        var services = new ServiceCollection();
        services.AddAuthServer(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<ActionTokenSettings>>().Value;
    }
}
