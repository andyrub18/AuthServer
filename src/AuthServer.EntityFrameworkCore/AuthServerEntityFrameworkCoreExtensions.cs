using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthServerEntityFrameworkCoreExtensions
{
    /// <summary>Stores users and OpenID Connect data in PostgreSQL.</summary>
    public static IServiceCollection AddAuthServerEntityFrameworkCore(this IServiceCollection services, string connectionString)
    {
        services.AddDbContext<AuthServerDbContext>(options => AuthServerDatabase.UseNpgsql(options, connectionString));

        new IdentityBuilder(typeof(User), services).AddEntityFrameworkStores<AuthServerDbContext>();

        services.AddOpenIddict()
            .AddCore(options => options
                .UseEntityFrameworkCore()
                .UseDbContext<AuthServerDbContext>()
                .ReplaceDefaultEntities<Guid>());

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
    public static DbContextOptionsBuilder UseNpgsql(DbContextOptionsBuilder options, string connectionString) =>
        options.UseNpgsql(connectionString, npgsql => npgsql.MigrationsHistoryTable(
            AuthServerDbContext.MigrationsHistoryTable, AuthServerDbContext.Schema));
}

/// <summary>Used only by <c>dotnet ef</c> to create migrations; it never opens a connection.</summary>
internal sealed class AuthServerDbContextFactory : IDesignTimeDbContextFactory<AuthServerDbContext>
{
    public AuthServerDbContext CreateDbContext(string[] args)
    {
        var options = new DbContextOptionsBuilder<AuthServerDbContext>();
        AuthServerDatabase.UseNpgsql(options, "Host=localhost;Database=authserver");
        return new AuthServerDbContext(options.Options);
    }
}
