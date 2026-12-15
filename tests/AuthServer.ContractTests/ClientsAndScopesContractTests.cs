using System.Net;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>The admin API's clients and API scopes (ADR-0007), under <c>admin.clients.manage</c>.</summary>
public sealed class ClientsAndScopesContractTests(ContractServer server)
{
    private const string RedirectUri = "https://app.example.test/signed-in";
    private const string PostLogoutRedirectUri = "https://app.example.test/signed-out";
    private const string HomeUri = "https://app.example.test/";

    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task A_client_is_created_with_its_secret_shown_once()
    {
        await using var cleanup = _consumer.Cleanup();
        var clientId = Consumer.Unique("contract-app");

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "clients", new
        {
            clientId,
            displayName = "Contract app",
            type = "confidential",
            redirectUris = new[] { RedirectUri },
            postLogoutRedirectUris = new[] { PostLogoutRedirectUri },
            homeUri = HomeUri,
        });
        var created = await cleanup.CreatedAsync(response, "clients");
        var id = created.GetProperty("id").GetString()!;
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"clients/{id}");
        var client = await Consumer.JsonAsync(read, HttpStatusCode.OK);
        using var list = await _consumer.AdminAsync(HttpMethod.Get, "clients");

        Assert.EndsWith($"/api/admin/v1/clients/{id}", response.Headers.Location?.OriginalString);
        Assert.False(string.IsNullOrEmpty(created.GetProperty("clientSecret").GetString()));
        Assert.False(client.TryGetProperty("clientSecret", out _));
        foreach (var answer in new[] { created, client })
        {
            Assert.Equal(clientId, answer.GetProperty("clientId").GetString());
            Assert.Equal("Contract app", answer.GetProperty("displayName").GetString());
            Assert.Equal("confidential", answer.GetProperty("type").GetString());
            Assert.Equal([RedirectUri], Consumer.Strings(answer, "redirectUris"));
            Assert.Equal([PostLogoutRedirectUri], Consumer.Strings(answer, "postLogoutRedirectUris"));
            Assert.Equal(HomeUri, answer.GetProperty("homeUri").GetString());
            Assert.Empty(Consumer.Strings(answer, "scopes"));
        }

        var listed = Assert.Single(Consumer.Items(await Consumer.JsonAsync(list, HttpStatusCode.OK)), item => item.GetProperty("id").GetString() == id);
        Assert.False(listed.TryGetProperty("clientSecret", out _));
    }

    [Fact]
    public async Task A_public_client_has_no_secret()
    {
        await using var cleanup = _consumer.Cleanup();

        var (id, created) = await CreateClientAsync(cleanup, "public", redirectUris: [RedirectUri]);
        using var rotated = await _consumer.AdminAsync(HttpMethod.Post, $"clients/{id}/secret");

        Assert.False(created.TryGetProperty("clientSecret", out _));
        await Consumer.ProblemAsync(rotated, HttpStatusCode.Conflict, "client.no_secret");
    }

    [Fact]
    public async Task A_merge_patch_replaces_lists_whole_and_null_clears_the_home_url()
    {
        await using var cleanup = _consumer.Cleanup();
        var (id, _) = await CreateClientAsync(cleanup, "confidential", redirectUris: [RedirectUri], homeUri: HomeUri);
        const string other = "https://other.example.test/signed-in";

        using var response = await _consumer.AdminAsync(HttpMethod.Patch, $"clients/{id}",
            Consumer.MergePatch($"{{\"displayName\":\"Renamed\",\"redirectUris\":[\"{other}\"],\"homeUri\":null}}"));

        var client = await Consumer.JsonAsync(response, HttpStatusCode.OK);
        Assert.Equal("Renamed", client.GetProperty("displayName").GetString());
        Assert.Equal([other], Consumer.Strings(client, "redirectUris"));
        Assert.Equal(JsonValueKind.Null, client.GetProperty("homeUri").ValueKind);
        Assert.Equal("confidential", client.GetProperty("type").GetString());
    }

    [Fact]
    public async Task A_new_secret_ends_the_old_one_at_once()
    {
        await using var cleanup = _consumer.Cleanup();
        var (id, created) = await CreateClientAsync(cleanup, "service");
        var old = new ContractCredentials(created.GetProperty("clientId").GetString()!, created.GetProperty("clientSecret").GetString()!);
        await _consumer.TokenAsync(old, scope: null);

        using var response = await _consumer.AdminAsync(HttpMethod.Post, $"clients/{id}/secret");
        var rotated = await Consumer.JsonAsync(response, HttpStatusCode.OK);
        using var withOld = await _consumer.ClientCredentialsAsync(old, scope: null);

        Assert.Equal(id, rotated.GetProperty("id").GetString());
        Assert.False(old.Secret == rotated.GetProperty("clientSecret").GetString(), "The new secret is the old one.");
        Assert.Equal("invalid_client", await Consumer.OAuthErrorAsync(withOld));
        await _consumer.TokenAsync(old with { Secret = rotated.GetProperty("clientSecret").GetString()! }, scope: null);
    }

    [Theory]
    [InlineData("admin.users.read")]
    [InlineData("admin.tenants.manage")]
    public async Task The_admin_api_grants_no_admin_scope(string scope)
    {
        await using var cleanup = _consumer.Cleanup();
        var (id, _) = await CreateClientAsync(cleanup, "service");

        using var created = await _consumer.AdminAsync(HttpMethod.Post, "clients",
            new { clientId = Consumer.Unique("contract-service"), displayName = "Contract service", type = "service", scopes = new[] { scope } });
        using var patched = await _consumer.AdminAsync(HttpMethod.Patch, $"clients/{id}", Consumer.MergePatch($"{{\"scopes\":[\"{scope}\"]}}"));

        await cleanup.RefusedAsync(created, "clients", HttpStatusCode.BadRequest, "validation_failed");
        await Consumer.ProblemAsync(patched, HttpStatusCode.BadRequest, "validation_failed");
    }

    // A client that holds an admin scope is the console's: here, the suite's own client. The change asked for would change nothing.
    [Fact]
    public async Task A_client_that_calls_the_admin_api_is_left_to_the_console()
    {
        using var list = await _consumer.AdminAsync(HttpMethod.Get, "clients");
        var own = Assert.Single(Consumer.Items(await Consumer.JsonAsync(list, HttpStatusCode.OK)),
            item => item.GetProperty("clientId").GetString() == server.Client.ClientId);

        using var response = await _consumer.AdminAsync(HttpMethod.Patch, $"clients/{own.GetProperty("id").GetString()}",
            Consumer.MergePatch(JsonSerializer.Serialize(new { displayName = own.GetProperty("displayName").GetString() })));

        await Consumer.ProblemAsync(response, HttpStatusCode.Conflict, "client.protected");
    }

    [Fact]
    public async Task A_client_id_is_unique_in_the_tenant()
    {
        await using var cleanup = _consumer.Cleanup();
        var (_, created) = await CreateClientAsync(cleanup, "service");

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "clients",
            new { clientId = created.GetProperty("clientId").GetString(), displayName = "Again", type = "service" });

        await cleanup.RefusedAsync(response, "clients", HttpStatusCode.Conflict, "client.id_taken");
    }

    [Fact]
    public async Task A_deleted_client_is_gone()
    {
        await using var cleanup = _consumer.Cleanup();
        var (id, created) = await CreateClientAsync(cleanup, "service");
        var credentials = new ContractCredentials(created.GetProperty("clientId").GetString()!, created.GetProperty("clientSecret").GetString()!);

        using var deleted = await _consumer.AdminAsync(HttpMethod.Delete, $"clients/{id}");
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"clients/{id}");
        using var token = await _consumer.ClientCredentialsAsync(credentials, scope: null);

        Consumer.NoContent(deleted);
        await Consumer.ProblemAsync(read, HttpStatusCode.NotFound, "client.not_found");
        Assert.Equal("invalid_client", await Consumer.OAuthErrorAsync(token));
    }

    [Fact]
    public async Task An_unknown_client_answers_404()
    {
        var unknown = Guid.NewGuid();

        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"clients/{unknown}");
        using var patched = await _consumer.AdminAsync(HttpMethod.Patch, $"clients/{unknown}", Consumer.MergePatch("{\"displayName\":\"x\"}"));
        using var deleted = await _consumer.AdminAsync(HttpMethod.Delete, $"clients/{unknown}");
        using var rotated = await _consumer.AdminAsync(HttpMethod.Post, $"clients/{unknown}/secret");

        foreach (var response in new[] { read, patched, deleted, rotated })
            await Consumer.ProblemAsync(response, HttpStatusCode.NotFound, "client.not_found");
    }

    [Theory]
    [InlineData("{\"clientId\":\"contract-x\",\"displayName\":\"x\",\"type\":\"confidential\"}")]
    [InlineData("{\"clientId\":\"contract-x\",\"displayName\":\"x\",\"type\":\"service\",\"redirectUris\":[\"https://app.example.test/\"]}")]
    [InlineData("{\"clientId\":\"contract-x\",\"displayName\":\"x\",\"type\":\"public\",\"redirectUris\":[\"not a uri\"]}")]
    [InlineData("{\"clientId\":\"contract-x\",\"displayName\":\"x\",\"type\":\"robot\"}")]
    [InlineData("{\"clientId\":\"contract-x\",\"displayName\":\"x\",\"type\":\"service\",\"secret\":\"chosen\"}")]
    public async Task An_invalid_client_is_refused(string json)
    {
        await using var cleanup = _consumer.Cleanup();

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "clients", json);

        await cleanup.RefusedAsync(response, "clients", HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task An_api_scope_is_created_read_changed_and_deleted()
    {
        await using var cleanup = _consumer.Cleanup();
        var name = Consumer.Unique("contract-scope");
        const string resource = "https://api.example.test";

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "scopes", new { name, displayName = "Orders", description = "Reads orders" });
        var created = await cleanup.CreatedAsync(response, "scopes");
        var id = created.GetProperty("id").GetString()!;
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"scopes/{id}");
        using var list = await _consumer.AdminAsync(HttpMethod.Get, "scopes");
        using var patched = await _consumer.AdminAsync(HttpMethod.Patch, $"scopes/{id}",
            Consumer.MergePatch($"{{\"description\":null,\"resources\":[\"{resource}\"]}}"));
        var changed = await Consumer.JsonAsync(patched, HttpStatusCode.OK);
        using var deleted = await _consumer.AdminAsync(HttpMethod.Delete, $"scopes/{id}");
        using var gone = await _consumer.AdminAsync(HttpMethod.Get, $"scopes/{id}");

        Assert.EndsWith($"/api/admin/v1/scopes/{id}", response.Headers.Location?.OriginalString);
        foreach (var answer in new[] { created, await Consumer.JsonAsync(read, HttpStatusCode.OK) })
        {
            Assert.Equal(name, answer.GetProperty("name").GetString());
            Assert.Equal("Orders", answer.GetProperty("displayName").GetString());
            Assert.Equal("Reads orders", answer.GetProperty("description").GetString());
            Assert.Equal([name], Consumer.Strings(answer, "resources"));
        }

        Assert.Single(Consumer.Items(await Consumer.JsonAsync(list, HttpStatusCode.OK)), item => item.GetProperty("id").GetString() == id);
        Assert.Equal("Orders", changed.GetProperty("displayName").GetString());
        Assert.Equal(JsonValueKind.Null, changed.GetProperty("description").ValueKind);
        Assert.Equal([resource], Consumer.Strings(changed, "resources"));
        Consumer.NoContent(deleted);
        await Consumer.ProblemAsync(gone, HttpStatusCode.NotFound, "api_scope.not_found");
    }

    [Fact]
    public async Task A_scope_a_client_is_allowed_isn_t_deleted_until_the_client_lets_it_go()
    {
        await using var cleanup = _consumer.Cleanup();
        var (scopeId, scope) = await CreateScopeAsync(cleanup);
        var (clientId, client) = await CreateClientAsync(cleanup, "service", scopes: [scope]);

        using var refused = await _consumer.AdminAsync(HttpMethod.Delete, $"scopes/{scopeId}");
        var problem = await Consumer.ProblemAsync(refused, HttpStatusCode.Conflict, "api_scope.in_use");
        using var released = await _consumer.AdminAsync(HttpMethod.Patch, $"clients/{clientId}", Consumer.MergePatch("{\"scopes\":[]}"));
        using var deleted = await _consumer.AdminAsync(HttpMethod.Delete, $"scopes/{scopeId}");

        Assert.Contains(client.GetProperty("clientId").GetString(), Consumer.Strings(problem, "clientIds"));
        Assert.Equal([scope], Consumer.Strings(client, "scopes"));
        Assert.Empty(Consumer.Strings(await Consumer.JsonAsync(released, HttpStatusCode.OK), "scopes"));
        Consumer.NoContent(deleted);
    }

    [Fact]
    public async Task A_scope_name_is_unique_in_the_tenant()
    {
        await using var cleanup = _consumer.Cleanup();
        var (_, name) = await CreateScopeAsync(cleanup);

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "scopes", new { name });

        await cleanup.RefusedAsync(response, "scopes", HttpStatusCode.Conflict, "api_scope.name_taken");
    }

    [Theory]
    [InlineData("openid")]
    [InlineData("admin.anything")]
    [InlineData("authserver-admin")]
    [InlineData("")]
    public async Task A_reserved_or_empty_scope_name_is_refused(string name)
    {
        await using var cleanup = _consumer.Cleanup();

        using var response = await _consumer.AdminAsync(HttpMethod.Post, "scopes", new { name });

        await cleanup.RefusedAsync(response, "scopes", HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task An_unknown_scope_answers_404()
    {
        var unknown = Guid.NewGuid();

        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"scopes/{unknown}");
        using var patched = await _consumer.AdminAsync(HttpMethod.Patch, $"scopes/{unknown}", Consumer.MergePatch("{\"description\":\"x\"}"));
        using var deleted = await _consumer.AdminAsync(HttpMethod.Delete, $"scopes/{unknown}");

        foreach (var response in new[] { read, patched, deleted })
            await Consumer.ProblemAsync(response, HttpStatusCode.NotFound, "api_scope.not_found");
    }

    private async Task<(string Id, JsonElement Client)> CreateClientAsync(
        Consumer.Leftovers cleanup, string type, string[]? redirectUris = null, string? homeUri = null, string[]? scopes = null)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "clients", new
        {
            clientId = Consumer.Unique("contract-client"),
            displayName = "Contract client",
            type,
            redirectUris = redirectUris ?? [],
            homeUri,
            scopes = scopes ?? [],
        });
        var client = await cleanup.CreatedAsync(response, "clients");
        return (client.GetProperty("id").GetString()!, client);
    }

    private async Task<(string Id, string Name)> CreateScopeAsync(Consumer.Leftovers cleanup)
    {
        var name = Consumer.Unique("contract-scope");
        using var response = await _consumer.AdminAsync(HttpMethod.Post, "scopes", new { name });
        return ((await cleanup.CreatedAsync(response, "scopes")).GetProperty("id").GetString()!, name);
    }
}
