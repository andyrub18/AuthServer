using System.Security.Claims;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Endpoints;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Microsoft.AspNetCore.Builder;

public static class AuthServerApplicationExtensions
{
    /// <summary>
    /// Maps the OpenID Connect endpoints under <c>/connect</c>. The pages are Razor Pages in the <c>Auth</c> area,
    /// mapped by the host's own <c>MapRazorPages()</c>.
    /// </summary>
    public static IEndpointRouteBuilder MapAuthServer(this IEndpointRouteBuilder endpoints)
    {
        endpoints.MapMethods("connect/authorize", [HttpMethods.Get, HttpMethods.Post], AuthorizationEndpoint.HandleAsync);
        endpoints.MapPost("connect/token", TokenEndpoint.HandleAsync);
        endpoints.MapMethods("connect/logout", [HttpMethods.Get, HttpMethods.Post], EndSessionEndpoint.HandleAsync);
        endpoints.MapMethods("connect/userinfo", [HttpMethods.Get, HttpMethods.Post], UserInfoEndpoint.HandleAsync);
        return endpoints;
    }

    /// <summary>
    /// Creates the administrator from <c>AuthServer:Bootstrap</c> when the server has none yet.
    /// Does nothing when the bootstrap settings are absent or an administrator exists.
    /// </summary>
    public static async Task EnsureAuthServerAdministratorAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        await using var scope = services.CreateAsyncScope();
        var provider = scope.ServiceProvider;

        var bootstrap = provider.GetRequiredService<IOptions<AuthServerOptions>>().Value.Bootstrap;
        if (string.IsNullOrWhiteSpace(bootstrap.Email) || string.IsNullOrEmpty(bootstrap.Password))
            return;

        var userManager = provider.GetRequiredService<UserManager<User>>();
        var adminClaim = new Claim(AdminClaims.Type, AdminClaims.Global);
        if ((await userManager.GetUsersForClaimAsync(adminClaim)).Count > 0)
            return;

        // Never promote an existing account: whoever registered that address may not be the operator.
        if (await userManager.FindByEmailAsync(bootstrap.Email) is not null)
            throw new InvalidOperationException(
                $"Cannot create the bootstrap administrator: an account with {bootstrap.Email} already exists. Choose another address.");

        var user = new User
        {
            UserName = bootstrap.Email,
            Email = bootstrap.Email,
            EmailConfirmed = true,
            CreatedAt = provider.GetRequiredService<TimeProvider>().GetUtcNow(),
        };

        ThrowIfFailed(await userManager.CreateAsync(user, bootstrap.Password));
        ThrowIfFailed(await userManager.AddClaimAsync(user, adminClaim));

        provider.GetRequiredService<ILoggerFactory>().CreateLogger("AuthServer.Bootstrap").LogWarning(
            "Created the bootstrap administrator {Email}. Remove AuthServer:Bootstrap from the configuration.", bootstrap.Email);
    }

    private static void ThrowIfFailed(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(
                "Cannot create the bootstrap administrator: " + string.Join(" ", result.Errors.Select(error => error.Description)));
    }
}
