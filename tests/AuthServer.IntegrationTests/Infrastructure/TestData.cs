using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests.Infrastructure;

public static class TestData
{
    public const string Password = "Test-Passw0rd";

    public static string Unique(string prefix) => $"{prefix}-{Guid.NewGuid():N}";

    public static async Task<User> CreateUserAsync(this AuthServerFactory factory, bool emailConfirmed = true)
    {
        var email = $"{Unique("user")}@example.test";
        var user = new User
        {
            UserName = email,
            Email = email,
            EmailConfirmed = emailConfirmed,
            FirstName = "Ada",
            LastName = "Lovelace",
            CreatedAt = DateTimeOffset.UtcNow,
        };

        var result = await factory.UseAsync<UserManager<User>, IdentityResult>(users => users.CreateAsync(user, Password));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors.Select(error => error.Description)));
        return user;
    }

    public static async Task<string> CreateApiScopeAsync(this AuthServerFactory factory)
    {
        var name = Unique("api");
        var result = await factory.UseAsync<ScopeService, AdminResult<string>>(scopes =>
            scopes.CreateAsync(new ScopeInput(name, "Test API", null, []), TestContext.Current.CancellationToken));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return name;
    }

    public static async Task<TestClient> CreateClientAsync(this AuthServerFactory factory, ClientType type, params string[] apiScopes)
    {
        var clientId = Unique("client");
        var redirectUri = $"https://{clientId}.test/callback";
        var postLogoutRedirectUri = $"https://{clientId}.test/signed-out";

        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(clients => clients.CreateAsync(
            new ClientInput(clientId, "Test client", type, [redirectUri], [postLogoutRedirectUri], apiScopes),
            TestContext.Current.CancellationToken));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));

        return new TestClient(clientId, redirectUri, postLogoutRedirectUri, result.Value!.ClientSecret);
    }

    /// <summary>Runs <paramref name="action"/> with a service from a fresh scope of the server's container.</summary>
    public static async Task<TResult> UseAsync<TService, TResult>(this AuthServerFactory factory, Func<TService, Task<TResult>> action)
        where TService : notnull
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }
}
