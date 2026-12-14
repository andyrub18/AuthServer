using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.Tests;

/// <summary>An app that embeds AuthServer and uses Identity for its own users keeps its own Identity setup (CLAUDE.md, principle 4).</summary>
public sealed class EmbeddingTests
{
    [Fact]
    public void A_host_app_s_security_stamp_validators_and_settings_stay_its_own()
    {
        var services = new ServiceCollection();
        services.AddIdentityCore<HostUser>().AddSignInManager();

        services.AddAuthServer(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Credentials:Mode"] = "Ephemeral" })
            .Build());

        Assert.Equal(typeof(SecurityStampValidator<HostUser>),
            Assert.Single(services, service => service.ServiceType == typeof(ISecurityStampValidator)).ImplementationType);
        Assert.Equal(typeof(TwoFactorSecurityStampValidator<HostUser>),
            Assert.Single(services, service => service.ServiceType == typeof(ITwoFactorSecurityStampValidator)).ImplementationType);
        using var provider = services.BuildServiceProvider();
        Assert.Null(provider.GetRequiredService<IOptions<SecurityStampValidatorOptions>>().Value.OnRefreshingPrincipal);
    }

    private sealed class HostUser : IdentityUser;
}
