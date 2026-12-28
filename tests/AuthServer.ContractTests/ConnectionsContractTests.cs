using System.Net;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>The admin API's connections to a tenant's own identity providers (ADR-0030), under <c>admin.connections.manage</c>.</summary>
public sealed class ConnectionsContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task A_connection_is_created_and_read_without_its_secret()
    {
        await using var cleanup = _consumer.Cleanup();
        var domain = NewDomain();

        using var response = await CreateAsync(domain);
        var created = await cleanup.CreatedAsync(response, "connections");
        var id = created.GetProperty("id").GetGuid();
        using var read = await AdminAsync(HttpMethod.Get, $"connections/{id}");
        var connection = await Consumer.JsonAsync(read, HttpStatusCode.OK);
        using var list = await AdminAsync(HttpMethod.Get, "connections");

        Assert.EndsWith($"/api/admin/v1/connections/{id}", response.Headers.Location?.OriginalString);
        foreach (var answer in new[] { created, connection })
        {
            Assert.Equal("oidc", answer.GetProperty("kind").GetString());
            Assert.Equal("Contract provider", answer.GetProperty("name").GetString());
            Assert.Equal("https://idp.example.test", answer.GetProperty("issuer").GetString());
            Assert.Equal("contract-app", answer.GetProperty("clientId").GetString());
            Assert.Equal([domain], Consumer.Strings(answer, "domains"));
            Assert.EndsWith($"/connect/upstream/{id}/callback", answer.GetProperty("redirectUri").GetString());
            foreach (var rule in new[] { "createUsers", "required", "trustsSecondFactor", "enabled" })
                Assert.False(answer.GetProperty(rule).GetBoolean());
            Assert.False(answer.TryGetProperty("clientSecret", out _));
        }

        Assert.Contains(Consumer.Items(await Consumer.JsonAsync(list, HttpStatusCode.OK)), item => item.GetProperty("id").GetGuid() == id);
    }

    [Fact]
    public async Task A_merge_patch_replaces_the_domains_whole_and_leaves_what_it_does_not_name()
    {
        await using var cleanup = _consumer.Cleanup();
        using var response = await CreateAsync(NewDomain());
        var id = (await cleanup.CreatedAsync(response, "connections")).GetProperty("id").GetGuid();
        var other = NewDomain();

        using var patched = await AdminAsync(HttpMethod.Patch, $"connections/{id}",
            Consumer.MergePatch($"{{\"domains\":[\"{other}\"],\"trustsSecondFactor\":true}}"));

        var connection = await Consumer.JsonAsync(patched, HttpStatusCode.OK);
        Assert.Equal([other], Consumer.Strings(connection, "domains"));
        Assert.True(connection.GetProperty("trustsSecondFactor").GetBoolean());
        Assert.Equal("Contract provider", connection.GetProperty("name").GetString());
    }

    [Fact]
    public async Task The_kind_and_the_issuer_are_fixed()
    {
        await using var cleanup = _consumer.Cleanup();
        using var response = await CreateAsync(NewDomain());
        var id = (await cleanup.CreatedAsync(response, "connections")).GetProperty("id").GetGuid();

        using var kind = await AdminAsync(HttpMethod.Patch, $"connections/{id}", Consumer.MergePatch("{\"kind\":\"google\"}"));
        using var issuer = await AdminAsync(HttpMethod.Patch, $"connections/{id}", Consumer.MergePatch("{\"issuer\":\"https://other.example.test\"}"));

        await Consumer.ProblemAsync(kind, HttpStatusCode.BadRequest, "validation_failed");
        await Consumer.ProblemAsync(issuer, HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task A_domain_that_another_connection_has_answers_409()
    {
        await using var cleanup = _consumer.Cleanup();
        var domain = NewDomain();
        using var first = await CreateAsync(domain);
        await cleanup.CreatedAsync(first, "connections");

        using var second = await CreateAsync(domain);

        await cleanup.RefusedAsync(second, "connections", HttpStatusCode.Conflict, "connection.domain_taken");
    }

    [Fact]
    public async Task A_deleted_connection_is_gone()
    {
        await using var cleanup = _consumer.Cleanup();
        using var response = await CreateAsync(NewDomain());
        var id = (await cleanup.CreatedAsync(response, "connections")).GetProperty("id").GetGuid();

        Consumer.NoContent(await AdminAsync(HttpMethod.Delete, $"connections/{id}"));

        using var read = await AdminAsync(HttpMethod.Get, $"connections/{id}");
        using var again = await AdminAsync(HttpMethod.Delete, $"connections/{id}");
        await Consumer.ProblemAsync(read, HttpStatusCode.NotFound, "connection.not_found");
        await Consumer.ProblemAsync(again, HttpStatusCode.NotFound, "connection.not_found");
    }

    // Disabled: no one signs in to the suite's tenant through it, and its sign-in page stays as it is.
    private Task<HttpResponseMessage> CreateAsync(string domain) => AdminAsync(HttpMethod.Post, "connections", new
    {
        kind = "oidc",
        name = "Contract provider",
        issuer = "https://idp.example.test",
        clientId = "contract-app",
        clientSecret = "a secret for the contract suite",
        domains = new[] { domain },
        enabled = false,
    });

    private async Task<HttpResponseMessage> AdminAsync(HttpMethod method, string path, object? body = null) =>
        await _consumer.AdminAsync(method, path, body, token: await _consumer.AdminTokenAsync(Consumer.ConnectionsManage));

    private static string NewDomain() => $"{Consumer.Unique("contract")}.example.test";
}
