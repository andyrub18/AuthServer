using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.Routing.Matching;
using Microsoft.AspNetCore.Routing.Patterns;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.Tests;

/// <summary>
/// An embedding app's routes and the server's endpoints share the route table without taking each other's requests. These run the
/// policy on candidate sets; <c>EmbeddingRoutingTests</c> runs it through real routing.
/// </summary>
public sealed class TenantEndpointMatcherPolicyTests
{
    private static readonly Endpoint HostEndpoint = Route("/api/admin/v1/users", "host app");
    private static readonly Endpoint ServerEndpoint = Route("/api/admin/v1/users", "server", TenantEndpointMetadata.Instance);
    private static readonly Endpoint ErrorPage = Route("/Auth/Error", "error page", TenantEndpointMetadata.AlsoOutsideTenants);

    // What routing answers on its own, such as a 405: not a route of the app's.
    private static readonly Endpoint RoutingEndpoint = new(_ => Task.CompletedTask, EndpointMetadataCollection.Empty, "405");

    [Fact]
    public async Task Outside_a_tenant_the_server_s_endpoints_give_way_to_the_host_app_s()
    {
        var candidates = Candidates(HostEndpoint, ServerEndpoint);

        await new TenantEndpointMatcherPolicy().ApplyAsync(Request(inTenant: false), candidates);

        Assert.True(candidates.IsValidCandidate(0));
        Assert.False(candidates.IsValidCandidate(1));
    }

    [Fact]
    public async Task Inside_a_tenant_only_the_server_s_endpoints_answer_its_paths()
    {
        var candidates = Candidates(HostEndpoint, ServerEndpoint);

        await new TenantEndpointMatcherPolicy().ApplyAsync(Request(inTenant: true), candidates);

        Assert.False(candidates.IsValidCandidate(0));
        Assert.True(candidates.IsValidCandidate(1));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_error_page_answers_inside_and_outside_tenants(bool inTenant)
    {
        var candidates = Candidates(ErrorPage);

        await new TenantEndpointMatcherPolicy().ApplyAsync(Request(inTenant), candidates);

        Assert.True(candidates.IsValidCandidate(0));
    }

    [Theory]
    [InlineData("_content/AuthServer.AspNetCore/css/authserver.css", true)]
    [InlineData("/_content/AuthServer.AspNetCore/css/authserver.xny0zd5b48.css", true)]
    [InlineData("_content/HostApp/site.css", false)]
    [InlineData("{**path}", false)]
    public async Task Inside_a_tenant_the_library_s_static_assets_are_the_server_s(string pattern, bool kept)
    {
        var candidates = Candidates(Route(pattern, "static asset"));

        await new TenantEndpointMatcherPolicy().ApplyAsync(Request(inTenant: true), candidates);

        Assert.Equal(kept, candidates.IsValidCandidate(0));
    }

    [Fact]
    public async Task Inside_a_tenant_routing_s_own_answers_stay()
    {
        var candidates = Candidates(RoutingEndpoint);

        await new TenantEndpointMatcherPolicy().ApplyAsync(Request(inTenant: true), candidates);

        Assert.True(candidates.IsValidCandidate(0));
    }

    // A host route with parameters (a catch-all, a fallback) can match a server path inside a tenant without sharing a node with one.
    [Fact]
    public void It_applies_to_every_route() =>
        Assert.True(new TenantEndpointMatcherPolicy().AppliesToEndpoints([HostEndpoint]));

    private static RouteEndpoint Route(string pattern, string name, params object[] metadata) =>
        new(_ => Task.CompletedTask, RoutePatternFactory.Parse(pattern), 0, new EndpointMetadataCollection(metadata), name);

    private static CandidateSet Candidates(params Endpoint[] endpoints) =>
        new(endpoints, [.. endpoints.Select(_ => new RouteValueDictionary())], [.. endpoints.Select(_ => 0)]);

    private static DefaultHttpContext Request(bool inTenant)
    {
        var services = new ServiceCollection()
            .AddScoped<TenantContext>()
            .AddScoped<ITenantContext>(provider => provider.GetRequiredService<TenantContext>())
            .BuildServiceProvider()
            .CreateScope()
            .ServiceProvider;
        if (inTenant)
            services.GetRequiredService<TenantContext>().Use(new CurrentTenant(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed));

        return new DefaultHttpContext { RequestServices = services };
    }
}
