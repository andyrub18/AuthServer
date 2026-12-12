using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>A tenant, and its URLs on the test server.</summary>
public sealed record TestTenant(Guid Id, string Slug)
{
    /// <summary>The path of <paramref name="path"/> inside the tenant: "connect/token" gives "/t/{slug}/connect/token".</summary>
    public string Url(string path) => $"/t/{Slug}/{path.TrimStart('/')}";
}

public static class TestData
{
    public const string Password = "Test-Passw0rd";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static string Unique(string prefix) => $"{prefix}-{Guid.NewGuid():N}";

    public static async Task<TestTenant> CreateTenantAsync(this AuthServerFactory factory, SignUpMode signUp = SignUpMode.Closed)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var result = await scope.ServiceProvider.GetRequiredService<TenantService>().CreateAsync(
            new TenantInput($"t{Guid.NewGuid():N}"[..20], "Test tenant", signUp), Cancellation);
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return new TestTenant(result.Value!.Id, result.Value.Slug);
    }

    public static async Task<TestTenant> FindTenantAsync(this AuthServerFactory factory, string slug)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var tenant = await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindBySlugAsync(slug);
        Assert.NotNull(tenant);
        return new TestTenant(tenant.Id, tenant.Slug);
    }

    public static async Task<User> CreateUserAsync(
        this AuthServerFactory factory, TestTenant tenant, bool emailConfirmed = true, bool isAdministrator = false, string? email = null)
    {
        email ??= $"{Unique("user")}@example.test";
        var user = new User
        {
            UserName = email,
            Email = email,
            EmailConfirmed = emailConfirmed,
            IsAdministrator = isAdministrator,
            FirstName = "Ada",
            LastName = "Lovelace",
            CreatedAt = DateTimeOffset.UtcNow,
        };

        var result = await factory.UseAsync<UserManager<User>, IdentityResult>(tenant, users => users.CreateAsync(user, Password));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors.Select(error => error.Description)));
        return user;
    }

    public static async Task<string> CreateApiScopeAsync(this AuthServerFactory factory, TestTenant tenant)
    {
        var name = Unique("api");
        var result = await factory.UseAsync<ScopeService, AdminResult<string>>(tenant, scopes =>
            scopes.CreateAsync(new ScopeInput(name, "Test API", null, []), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return name;
    }

    public static Task<TestClient> CreateClientAsync(this AuthServerFactory factory, TestTenant tenant, ClientType type, params string[] apiScopes) =>
        factory.CreateClientWithIdAsync(tenant, Unique("client"), type, apiScopes);

    /// <summary>A client with a given id, for tests that register the same id in two tenants.</summary>
    public static async Task<TestClient> CreateClientWithIdAsync(
        this AuthServerFactory factory, TestTenant tenant, string clientId, ClientType type, params string[] apiScopes)
    {
        var redirectUri = $"https://{clientId}.test/callback";
        var postLogoutRedirectUri = $"https://{clientId}.test/signed-out";

        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients => clients.CreateAsync(
            new ClientInput(clientId, "Test client", type, [redirectUri], [postLogoutRedirectUri], apiScopes), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));

        return new TestClient(tenant, clientId, redirectUri, postLogoutRedirectUri, result.Value!.ClientSecret);
    }

    /// <summary>Runs <paramref name="action"/> with a service from a fresh scope of the server's container, inside <paramref name="tenant"/>.</summary>
    public static async Task<TResult> UseAsync<TService, TResult>(this AuthServerFactory factory, TestTenant tenant, Func<TService, Task<TResult>> action)
        where TService : notnull
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var stored = await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindAsync(tenant.Id);
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(stored!));
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }
}
