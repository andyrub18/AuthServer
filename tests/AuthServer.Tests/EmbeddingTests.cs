using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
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

    [Fact]
    public async Task A_host_app_s_password_rules_and_AuthServer_s_don_t_meet()
    {
        var services = new ServiceCollection();
        services.AddLogging();
        services.AddIdentityCore<HostUser>(identity => (identity.Password.RequiredLength, identity.Password.RequireDigit) = (40, true));
        // A check the app adds for AuthServer's users, before or after AuthServer's own.
        services.AddScoped<IPasswordValidator<User>, HostCheck>();

        services.AddAuthServer(new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Credentials:Mode"] = "Ephemeral" })
            .Build());

        using var provider = services.BuildServiceProvider();
        using var scope = provider.CreateScope();
        var options = scope.ServiceProvider.GetRequiredService<IOptions<IdentityOptions>>().Value.Password;
        Assert.Equal((40, true), (options.RequiredLength, options.RequireDigit));
        // Identity's defaults for the rest: AuthServer sets none.
        Assert.Equal(new PasswordOptions().RequireNonAlphanumeric, options.RequireNonAlphanumeric);
        Assert.Equal(typeof(PasswordValidator<HostUser>), Assert.Single(services, IsValidatorOf<HostUser>).ImplementationType);
        Assert.IsType<PasswordHasher<HostUser>>(scope.ServiceProvider.GetRequiredService<IPasswordHasher<HostUser>>());

        Assert.Equal([typeof(HostCheck), typeof(PasswordRules)], services.Where(IsValidatorOf<User>).Select(service => service.ImplementationType));
        Assert.IsType<UserPasswordHasher>(scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>());
        var rules = new PasswordRules(new TenantContext());
        Assert.True((await rules.ValidateAsync(null!, new User(), "a quiet lamp by the river")).Succeeded);
    }

    private static bool IsValidatorOf<TUser>(ServiceDescriptor service) where TUser : class =>
        service.ServiceType == typeof(IPasswordValidator<TUser>);

    private sealed class HostUser : IdentityUser;

    private sealed class HostCheck : IPasswordValidator<User>
    {
        public Task<IdentityResult> ValidateAsync(UserManager<User> manager, User user, string? password) =>
            Task.FromResult(IdentityResult.Success);
    }
}
