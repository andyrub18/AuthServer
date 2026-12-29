using AuthServer.Core.Tenancy;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// Two products' looks and one for tenants without a theme (ADR-0037), on <see cref="AuthServerFactory.Themed"/>: <c>harbor</c>, green, with
/// a dark variant, its own fonts and corners; <c>forest</c>, brown; and <c>default</c>.
/// </summary>
public static class TestThemes
{
    /// <summary>What a page of a tenant with each theme says in its style, light colors only.</summary>
    public const string Harbor = "--background: #eef4f1; --accent: #0b6e4f; --link: #0b6e4f; --font: 'Trebuchet MS', sans-serif; --radius: 2px;";
    public const string Forest = "--background: #f6f1ea; --accent: #7a3e12; --link: #7a3e12;";
    public const string Default = "--background: #ffffff;";

    /// <summary>Under <c>AuthServer</c>.</summary>
    public static IReadOnlyList<(string Name, string Value)> Settings { get; } =
    [
        ("Themes:0:Name", "harbor"),
        ("Themes:0:Colors:Accent", "#0b6e4f"),
        ("Themes:0:Colors:Background", "#eef4f1"),
        ("Themes:0:DarkColors:Background", "#101614"),
        ("Themes:0:DarkColors:Surface", "#18211e"),
        ("Themes:0:DarkColors:Text", "#e4ece8"),
        ("Themes:0:DarkColors:Muted", "#a2b0aa"),
        ("Themes:0:DarkColors:Border", "#34413c"),
        ("Themes:0:Fonts:0", "Trebuchet MS"),
        ("Themes:0:Fonts:1", "sans-serif"),
        ("Themes:0:CornerRadius", "2"),
        ("Themes:1:Name", "forest"),
        ("Themes:1:Colors:Accent", "#7a3e12"),
        ("Themes:1:Colors:Background", "#f6f1ea"),
        ("Themes:2:Name", "default"),
        ("Themes:2:Colors:Background", "#ffffff"),
    ];

    /// <summary>A tenant of the test's own with <paramref name="theme"/>, picked on the server that has it.</summary>
    public static async Task<TestTenant> CreateThemedTenantAsync(this AuthServerFactory factory, string theme)
    {
        ArgumentNullException.ThrowIfNull(factory);
        await using var scope = factory.Themed.Services.CreateAsyncScope();
        var operators = await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindAsync(factory.System.Id);
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(operators!));
        var result = await scope.ServiceProvider.GetRequiredService<TenantService>().CreateAsync(
            new TenantInput($"t{Guid.NewGuid():N}"[..20], "Test tenant", SignUpMode.Closed, theme), TestContext.Current.CancellationToken);
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return new TestTenant(result.Value!.Id, result.Value.Slug);
    }

    /// <summary>The theme that is stored, whatever the server that shows it has.</summary>
    public static async Task<string?> ThemeOfAsync(this AuthServerFactory factory, Guid tenantId)
    {
        ArgumentNullException.ThrowIfNull(factory);
        await using var scope = factory.Services.CreateAsyncScope();
        return (await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindAsync(tenantId))!.Theme;
    }
}
