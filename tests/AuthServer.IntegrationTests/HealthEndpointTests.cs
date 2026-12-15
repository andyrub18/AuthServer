using System.Net;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.HealthChecks;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The standalone server's probes (ADR-0009): <c>/health/live</c> while the process runs, <c>/health/ready</c> once startup is done and the
/// database answers. A probe on the HTTP port gets its answer, never a redirect, and the status alone.
/// </summary>
public sealed class HealthEndpointTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("/health/live")]
    [InlineData("/health/ready")]
    public async Task A_probe_over_http_gets_the_status_alone_never_a_redirect_or_a_cached_answer(string path)
    {
        using var server = RedirectingToHttps();
        using var http = HttpClientFor(server);

        using var response = await http.GetAsync(path, Cancellation);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Healthy", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.True(response.Headers.CacheControl?.NoStore);
    }

    [Fact]
    public async Task The_rest_of_the_server_still_redirects_http_to_https()
    {
        using var server = RedirectingToHttps();
        using var http = HttpClientFor(server);

        using var response = await http.GetAsync(factory.System.Url("Auth/Account/Login"), Cancellation);

        Assert.Equal(HttpStatusCode.TemporaryRedirect, response.StatusCode);
        Assert.Equal(Uri.UriSchemeHttps, response.Headers.Location?.Scheme);
    }

    [Fact]
    public async Task A_failing_readiness_check_answers_503_without_its_details_and_liveness_still_answers()
    {
        using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddHealthChecks()
            .AddCheck("failing", () => HealthCheckResult.Unhealthy("db-internal.example refused the connection"), ["ready"])));
        using var http = HttpClientFor(server);

        using var ready = await http.GetAsync("/health/ready", Cancellation);
        using var live = await http.GetAsync("/health/live", Cancellation);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, ready.StatusCode);
        Assert.Equal("Unhealthy", await ready.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(HttpStatusCode.OK, live.StatusCode);
    }

    // A server with an HTTPS port, so UseHttpsRedirection redirects plain HTTP.
    private WebApplicationFactory<Program> RedirectingToHttps() =>
        factory.WithWebHostBuilder(builder => builder.UseSetting("https_port", "443"));

    private static HttpClient HttpClientFor(WebApplicationFactory<Program> server) =>
        server.CreateClient(new WebApplicationFactoryClientOptions { BaseAddress = new Uri("http://localhost"), AllowAutoRedirect = false });
}
