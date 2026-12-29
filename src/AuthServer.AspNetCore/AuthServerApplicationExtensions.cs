using AuthServer.AspNetCore;
using AuthServer.AspNetCore.AdminApi;
using AuthServer.AspNetCore.Endpoints;
using AuthServer.AspNetCore.Scim;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Audit;
using AuthServer.Core.Seeding;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Microsoft.AspNetCore.Builder;

public static class AuthServerApplicationExtensions
{
    /// <summary>
    /// Maps the OpenID Connect endpoints under <c>/connect</c>, the admin API under <c>/api/admin/v1</c> and SCIM under <c>/scim/v2</c>,
    /// reached inside a tenant (<c>/t/{slug}/connect/…</c>). The pages are Razor Pages in the <c>Auth</c> area, mapped by the host's own <c>MapRazorPages()</c>.
    /// </summary>
    public static IEndpointRouteBuilder MapAuthServer(this IEndpointRouteBuilder endpoints)
    {
        var connect = endpoints.MapGroup("connect")
            .WithMetadata(TenantEndpointMetadata.Instance)
            .AddEndpointFilter(TenantRequired.EndpointFilter);
        connect.MapMethods("authorize", [HttpMethods.Get, HttpMethods.Post], AuthorizationEndpoint.HandleAsync);
        connect.MapPost("token", TokenEndpoint.HandleAsync);
        connect.MapMethods("logout", [HttpMethods.Get, HttpMethods.Post], EndSessionEndpoint.HandleAsync);
        connect.MapMethods("userinfo", [HttpMethods.Get, HttpMethods.Post], UserInfoEndpoint.HandleAsync);

        connect.MapGet("upstream/{id:guid}/callback", UpstreamCallbackEndpoint.HandleAsync);
        connect.MapPost("upstream/{id:guid}/acs", UpstreamCallbackEndpoint.HandlePostAsync);
        connect.MapGet("upstream/{id:guid}/metadata", SamlMetadataEndpoint.HandleAsync);

        AdminApiEndpoints.Map(endpoints);
        ScimEndpoints.Map(endpoints);
        return endpoints;
    }

    /// <summary>
    /// Resolves the tenant from <c>/t/{slug}/…</c> and moves that prefix into <c>PathBase</c>. Call it before <c>UseRouting()</c>
    /// and <c>UseAuthentication()</c>. Requests outside <c>/t/</c> pass through untouched.
    /// </summary>
    public static IApplicationBuilder UseAuthServerTenancy(this IApplicationBuilder app) =>
        app.UseMiddleware<TenantResolutionMiddleware>();

    /// <summary>
    /// Creates the system tenant (the operators') the first time, then its first administrator from <c>AuthServer:Bootstrap</c>
    /// when it has none, then applies the seed file named by <c>AuthServer:Seed:Path</c> (ADR-0009). The administrator part does
    /// nothing when the bootstrap settings are absent or an administrator exists; the seed part, when no file is named.
    /// </summary>
    /// <exception cref="SeedFileException">The seed file breaks a rule, or one of its items couldn't be created.</exception>
    public static async Task InitializeAuthServerAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        await using var scope = services.CreateAsyncScope();
        var provider = scope.ServiceProvider;

        var system = await provider.GetRequiredService<TenantService>().EnsureSystemTenantAsync(cancellationToken);
        provider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(system));

        var options = provider.GetRequiredService<IOptions<AuthServerOptions>>().Value;
        await CreateBootstrapAdministratorAsync(provider, options.Bootstrap, cancellationToken);

        if (!string.IsNullOrWhiteSpace(options.Seed.Path))
            await SeedAsync(provider, options.Seed.Path, system, cancellationToken);
    }

    private static async Task CreateBootstrapAdministratorAsync(
        IServiceProvider provider, BootstrapAdminOptions bootstrap, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(bootstrap.Email) || string.IsNullOrEmpty(bootstrap.Password))
            return;

        var userManager = provider.GetRequiredService<UserManager<User>>();
        var administrators = userManager.Users.Where(user => user.IsAdministrator).Take(1);
        var hasAdministrator = administrators is IAsyncEnumerable<User> query ? await query.AnyAsync(cancellationToken) : administrators.Any();
        if (hasAdministrator)
            return;

        // Never promote an existing account: whoever registered that address may not be the operator.
        if (await userManager.FindByEmailAsync(bootstrap.Email) is not null)
            throw new InvalidOperationException(
                "Cannot create the bootstrap administrator: an account with the AuthServer:Bootstrap:Email address already exists. Choose another address.");

        var user = new User
        {
            UserName = bootstrap.Email,
            Email = bootstrap.Email,
            EmailConfirmed = true,
            IsAdministrator = true,
            CreatedAt = provider.GetRequiredService<TimeProvider>().GetUtcNow(),
        };

        ThrowIfFailed(await userManager.CreateAsync(user, bootstrap.Password));

        // Outside a request, the actor is the system (ADR-0006).
        await provider.GetRequiredService<AuditService>().RecordAsync(new AuditRecord(AuditActions.UserCreated, AuditSubject.User(user.Id)));

        provider.GetRequiredService<ILoggerFactory>().CreateLogger("AuthServer.Bootstrap").LogWarning(
            "Created the bootstrap administrator {UserId} in the system tenant. Remove AuthServer:Bootstrap from the configuration.", user.Id);
    }

    // ADR-0009: secrets and passwords come from environment variables; written in the file, only in Development and Testing.
    private static async Task SeedAsync(IServiceProvider provider, string path, Tenant system, CancellationToken cancellationToken)
    {
        var environment = provider.GetRequiredService<IHostEnvironment>();
        var fullPath = Path.GetFullPath(path, environment.ContentRootPath);
        if (!File.Exists(fullPath))
            throw new SeedFileException([$"AuthServer:Seed:Path names a file that doesn't exist: {fullPath}."]);

        await provider.GetRequiredService<StartupSeeder>().SeedAsync(
            await File.ReadAllTextAsync(fullPath, cancellationToken),
            Environment.GetEnvironmentVariable,
            allowLiteralSecrets: environment.IsDevelopment() || environment.IsEnvironment(TestingEnvironment),
            system,
            cancellationToken);
    }

    /// <summary>The environment the tests run in: like Development, it may hold secrets written in a seed file (ADR-0009).</summary>
    private const string TestingEnvironment = "Testing";

    private static void ThrowIfFailed(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(
                // Codes, not descriptions: Identity's descriptions can quote the email address.
                "Cannot create the bootstrap administrator: " + string.Join(", ", result.Errors.Select(error => error.Code)));
    }
}
