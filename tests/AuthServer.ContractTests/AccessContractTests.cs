using System.Net;
using System.Text;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>
/// What every admin API call answers before it does anything: a token from the tenant's token endpoint for the admin API, with the
/// scope the call needs, and a JSON body. Answers are never cached.
/// </summary>
public sealed class AccessContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Theory]
    [InlineData("GET", "users/00000000-0000-0000-0000-000000000001")]
    [InlineData("POST", "users/search")]
    [InlineData("GET", "audit-events")]
    [InlineData("GET", "clients")]
    [InlineData("GET", "scopes")]
    [InlineData("GET", "tenant")]
    [InlineData("GET", "tenant/email-templates")]
    [InlineData("GET", "connections")]
    public async Task A_call_without_a_token_answers_401(string method, string path)
    {
        using var response = await _consumer.AdminAsync(new HttpMethod(method), path, method == "POST" ? "{}" : null, anonymous: true);

        await Consumer.ProblemAsync(response, HttpStatusCode.Unauthorized, "unauthorized");
        Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
    }

    [Fact]
    public async Task A_token_that_isn_t_one_answers_401_with_invalid_token()
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users/search", "{}", token: "not-a-token");

        await Consumer.ProblemAsync(response, HttpStatusCode.Unauthorized, "unauthorized");
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Contains("error=\"invalid_token\"", challenge.Parameter);
    }

    [Fact]
    public async Task A_token_for_another_api_answers_401()
    {
        await using var cleanup = _consumer.Cleanup();
        var scope = Consumer.Unique("contract-api");
        using var createdScope = await _consumer.AdminAsync(HttpMethod.Post, "scopes", new { name = scope });
        await cleanup.CreatedAsync(createdScope, "scopes");
        using var createdClient = await _consumer.AdminAsync(HttpMethod.Post, "clients",
            new { clientId = Consumer.Unique("contract-service"), displayName = "Contract service", type = "service", scopes = new[] { scope } });
        var client = await cleanup.CreatedAsync(createdClient, "clients");
        var token = await _consumer.TokenAsync(
            new ContractCredentials(client.GetProperty("clientId").GetString()!, client.GetProperty("clientSecret").GetString()!), scope);

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users/search", "{}", token: token);

        await Consumer.ProblemAsync(response, HttpStatusCode.Unauthorized, "unauthorized");
    }

    [Fact]
    public async Task A_token_from_this_tenant_answers_401_in_another_tenant()
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users/search", "{}", tenant: ContractServer.SystemTenant);

        await Consumer.ProblemAsync(response, HttpStatusCode.Unauthorized, "unauthorized");
    }

    [Theory]
    [InlineData("POST", "users", "admin.audit.read")]
    [InlineData("POST", "users/search", "admin.audit.read")]
    [InlineData("GET", "audit-events", "admin.users.manage")]
    [InlineData("GET", "clients", "admin.users.manage")]
    [InlineData("GET", "scopes", "admin.audit.read")]
    [InlineData("GET", "tenants", "admin.users.manage admin.audit.read admin.clients.manage")]
    [InlineData("GET", "tenant", "admin.users.manage admin.audit.read admin.clients.manage")]
    [InlineData("GET", "tenant/email-templates/invitation/en", "admin.users.manage admin.audit.read admin.clients.manage")]
    [InlineData("GET", "connections", "admin.users.manage admin.audit.read admin.clients.manage admin.tenant.manage")]
    public async Task A_token_without_the_scope_a_call_needs_answers_403(string method, string path, string scope)
    {
        var token = await _consumer.AdminTokenAsync(scope);

        using var response = await _consumer.AdminAsync(new HttpMethod(method), path, method == "POST" ? "{}" : null, token: token);

        await Consumer.ProblemAsync(response, HttpStatusCode.Forbidden, "insufficient_scope");
        var challenge = Assert.Single(response.Headers.WwwAuthenticate);
        Assert.Equal("Bearer", challenge.Scheme);
        Assert.Contains("error=\"insufficient_scope\"", challenge.Parameter);
    }

    [Fact]
    public async Task Users_manage_also_reads_users()
    {
        var token = await _consumer.AdminTokenAsync(Consumer.UsersManage);

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "users/search", new { limit = 1 }, token: token);

        await Consumer.JsonAsync(response, HttpStatusCode.OK);
    }

    [Fact]
    public async Task Answers_are_never_cached()
    {
        using var found = await _consumer.AdminAsync(HttpMethod.Post, "users/search", new { limit = 1 });
        using var missing = await _consumer.AdminAsync(HttpMethod.Get, $"users/{Guid.NewGuid()}");
        using var invalid = await _consumer.AdminAsync(HttpMethod.Post, "users", "{}");
        using var anonymous = await _consumer.AdminAsync(HttpMethod.Post, "users/search", "{}", anonymous: true);
        using var forbidden = await _consumer.AdminAsync(HttpMethod.Get, "clients", token: await _consumer.AdminTokenAsync(Consumer.AuditRead));

        foreach (var response in new[] { found, missing, invalid, anonymous, forbidden })
            Assert.True(response.Headers.CacheControl?.NoStore, $"{(int)response.StatusCode} has no 'Cache-Control: no-store'.");
    }

    [Theory]
    [InlineData("POST", "users")]
    [InlineData("POST", "users/search")]
    [InlineData("POST", "clients")]
    public async Task A_body_that_isn_t_json_answers_415(string method, string path)
    {
        using var response = await _consumer.AdminAsync(new HttpMethod(method), path,
            new StringContent("email=someone@example.test", Encoding.UTF8, "application/x-www-form-urlencoded"));

        await Consumer.ProblemAsync(response, HttpStatusCode.UnsupportedMediaType, "unsupported_media_type");
    }

    [Fact]
    public async Task A_merge_patch_body_is_accepted_as_json_too()
    {
        await using var cleanup = _consumer.Cleanup();
        using var created = await _consumer.AdminAsync(HttpMethod.Post, "users", new { email = Consumer.NewEmail() });
        var id = cleanup.User((await Consumer.JsonAsync(created, HttpStatusCode.Created)).GetProperty("id").GetGuid());

        using var response = await _consumer.AdminAsync(HttpMethod.Patch, $"users/{id}", "{\"firstName\":\"Plain\"}");

        Assert.Equal("Plain", (await Consumer.JsonAsync(response, HttpStatusCode.OK)).GetProperty("firstName").GetString());
    }
}
