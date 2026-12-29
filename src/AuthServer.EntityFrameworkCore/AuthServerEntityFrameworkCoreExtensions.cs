using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Directories;
using AuthServer.Core.Email;
using AuthServer.Core.Keys;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthServerEntityFrameworkCoreExtensions
{
    /// <summary>Stores tenants, users, OpenID Connect data and signing keys in PostgreSQL.</summary>
    /// <remarks>
    /// The connection's role must not be a superuser or have BYPASSRLS: the server checks it at startup, since row-level
    /// security, half of tenant isolation, wouldn't apply.
    /// </remarks>
    public static IServiceCollection AddAuthServerEntityFrameworkCore(this IServiceCollection services, string connectionString)
    {
        services.TryAddScoped<TenantContext>();
        services.TryAddScoped<ITenantContext>(provider => provider.GetRequiredService<TenantContext>());
        services.TryAddSingleton<TenantConnectionInterceptor>();

        services.AddDbContext<AuthServerDbContext>((provider, options) => AuthServerDatabase
            .UseNpgsql(options, connectionString)
            .AddInterceptors(provider.GetRequiredService<TenantConnectionInterceptor>()));

        new IdentityBuilder(typeof(User), services).AddEntityFrameworkStores<AuthServerDbContext>();
        services.Replace(ServiceDescriptor.Scoped<IUserStore<User>, AuthServerUserStore>());

        services.AddOpenIddict()
            .AddCore(options => options
                .UseEntityFrameworkCore()
                .UseDbContext<AuthServerDbContext>()
                .ReplaceDefaultEntities<AuthServerApplication, AuthServerAuthorization, AuthServerScope, AuthServerToken, Guid>());

        services.TryAddScoped<ITenantStore, TenantStore>();
        services.TryAddScoped<ITenantLogoStore, TenantLogoStore>();
        services.TryAddScoped<IEmailTemplateStore, EmailTemplateStore>();
        services.TryAddScoped<ISigningKeyStore, SigningKeyStore>();
        services.TryAddScoped<ISessionStore, SessionStore>();
        services.TryAddScoped<IAuditStore, AuditStore>();
        services.TryAddScoped<IActionTokenStore, ActionTokenStore>();
        services.TryAddScoped<IUserErasureStore, UserErasureStore>();
        services.TryAddScoped<IUserLockStore, UserLockStore>();
        services.TryAddScoped<IPasskeyStore, PasskeyStore>();
        services.TryAddScoped<IConnectionStore, ConnectionStore>();
        services.TryAddScoped<IExternalLoginStore, ExternalLoginStore>();
        services.TryAddScoped<IAnsweredRequestStore, AnsweredRequestStore>();
        services.TryAddScoped<IDirectoryAttemptStore, DirectoryAttemptStore>();
        services.TryAddScoped<IDirectoryStore, DirectoryStore>();
        services.AddHostedService<DatabaseRoleCheck>();

        return services;
    }

    /// <summary>Applies pending migrations. Meant for development and single-instance installs.</summary>
    public static async Task MigrateAuthServerDatabaseAsync(this IServiceProvider services, CancellationToken cancellationToken = default)
    {
        await using var scope = services.CreateAsyncScope();
        await scope.ServiceProvider.GetRequiredService<AuthServerDbContext>().Database.MigrateAsync(cancellationToken);
    }
}

internal static class AuthServerDatabase
{
    /// <remarks>Conflicts between transactions are tried again (<see cref="ConflictRetryStrategy"/>, ADR-0008).</remarks>
    public static DbContextOptionsBuilder UseNpgsql(DbContextOptionsBuilder options, string connectionString) =>
        options.UseNpgsql(connectionString, npgsql => npgsql
            .MigrationsHistoryTable(AuthServerDbContext.MigrationsHistoryTable, AuthServerDbContext.Schema)
            .ExecutionStrategy(dependencies => new ConflictRetryStrategy(dependencies)));
}

/// <summary>Used only by <c>dotnet ef</c> to create migrations; it never opens a connection.</summary>
internal sealed class AuthServerDbContextFactory : IDesignTimeDbContextFactory<AuthServerDbContext>
{
    public AuthServerDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<AuthServerDbContext>();
        AuthServerDatabase.UseNpgsql(options, "Host=localhost;Database=authserver");
        return new AuthServerDbContext(options.Options, new TenantContext());
    }
}
