using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

namespace AuthServer.AspNetCore.RateLimiting;

/// <summary>
/// A hash that no one knows the password of, made by Identity's hasher when the server starts. A sign-in refused without a hash (an
/// unknown address, an account without a password) checks this one, so its answer takes as long as the others' (ADR-0023).
/// </summary>
internal sealed class DecoyPassword(IServiceScopeFactory scopes) : IHostedService
{
    private readonly Lazy<string> _hash = new(() =>
    {
        // The app's own hasher and settings: a scoped service, since Identity's is.
        using var scope = scopes.CreateScope();
        return scope.ServiceProvider.GetRequiredService<IPasswordHasher<User>>().HashPassword(new User(), Guid.NewGuid().ToString());
    });

    public string Hash => _hash.Value;

    public Task StartAsync(CancellationToken cancellationToken)
    {
        _ = Hash;
        return Task.CompletedTask;
    }

    public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
}
