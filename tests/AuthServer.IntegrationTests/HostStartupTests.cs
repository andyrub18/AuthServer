using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>Configurations the server refuses to run with, because they would quietly weaken tenant isolation.</summary>
public sealed class HostStartupTests(AuthServerFactory factory)
{
    [Fact]
    public void The_server_refuses_to_start_as_a_role_that_bypasses_row_level_security()
    {
        using var server = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:AuthServer", factory.SuperuserConnectionString);
            builder.UseSetting("Database:ApplyMigrationsOnStartup", "false");
        });

        var error = Assert.ThrowsAny<Exception>(() => server.Services);

        Assert.Contains("superuser or a role with BYPASSRLS", Messages(error));
    }

    [Fact]
    public void In_production_mode_the_server_refuses_to_keep_the_key_ring_unencrypted()
    {
        using var server = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Production");
            builder.UseSetting("ConnectionStrings:AuthServer", "Host=localhost;Database=unused");
            builder.UseSetting("AuthServer:Credentials:Mode", "Certificates");
            builder.UseSetting("DataProtection:Certificate:Path", "");
        });

        var error = Assert.ThrowsAny<Exception>(() => server.Services);

        Assert.Contains("DataProtection:Certificate:Path is required", Messages(error));
    }

    [Fact]
    public void Outside_development_the_server_refuses_to_start_without_a_public_origin()
    {
        using var server = factory.WithWebHostBuilder(builder => builder.UseSetting("AuthServer:PublicOrigin", null));

        var error = Assert.ThrowsAny<Exception>(() => server.Services);

        Assert.Contains("AuthServer:PublicOrigin is required outside Development", Messages(error));
    }

    private static string Messages(Exception error) =>
        string.Join(" | ", Enumerable.Repeat(error, 1)
            .Concat(error is AggregateException aggregate ? aggregate.Flatten().InnerExceptions : [])
            .SelectMany(exception => Chain(exception))
            .Select(exception => exception.Message));

    private static IEnumerable<Exception> Chain(Exception error)
    {
        for (var current = error; current is not null; current = current.InnerException)
            yield return current;
    }
}
