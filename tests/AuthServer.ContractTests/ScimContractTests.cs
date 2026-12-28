using System.Net;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>
/// The tenant's users through SCIM 2.0 (ADR-0032), with the requests that directories send: Entra ID's and Okta's, as their documentation
/// writes them.
/// </summary>
public sealed class ScimContractTests(ContractServer server)
{
    private const string UserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";

    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task A_token_request_without_a_scope_opens_the_endpoint_and_nothing_else()
    {
        using var answer = await _consumer.ClientCredentialsAsync(server.Client, scope: null);
        var body = await Consumer.JsonAsync(answer, HttpStatusCode.OK);
        var token = body.GetProperty("access_token").GetString()!;

        Assert.Equal("admin.scim.manage", body.GetProperty("scope").GetString());
        using var users = await _consumer.ScimAsync(HttpMethod.Get, "Users?count=1", token: token);
        await ScimJsonAsync(users);
        using var admin = await _consumer.AdminAsync(HttpMethod.Get, "clients", token: token);
        await Consumer.ProblemAsync(admin, HttpStatusCode.Forbidden, "insufficient_scope");
    }

    [Fact]
    public async Task Another_scope_does_not_open_the_endpoint()
    {
        using var refused = await _consumer.ScimAsync(HttpMethod.Get, "Users", token: await _consumer.AdminTokenAsync(Consumer.UsersManage));

        await RefusedAsync(refused, HttpStatusCode.Forbidden);
    }

    [Fact]
    public async Task A_directory_finds_no_one_creates_a_user_and_finds_them()
    {
        await using var cleanup = _consumer.Cleanup();
        var (userName, email) = (Consumer.Unique("Test_User"), Consumer.NewEmail());

        // What Entra ID's "Test Connection" asks too: a user who doesn't exist is an empty list, not a 404.
        Assert.Empty(await FindAsync($"userName eq \"{userName}\""));
        using var response = await CreateAsync(userName, email);
        var created = await CreatedAsync(cleanup, response);
        var id = created.GetProperty("id").GetString();

        Assert.Equal(server.Url($"scim/v2/Users/{id}").AbsoluteUri, response.Headers.Location?.OriginalString);
        Assert.Equal((userName, true), (created.GetProperty("userName").GetString(), created.GetProperty("active").GetBoolean()));
        Assert.Equal(("givenName", "familyName"),
            (created.GetProperty("name").GetProperty("givenName").GetString(), created.GetProperty("name").GetProperty("familyName").GetString()));
        Assert.Equal(email, EmailOf(created));
        Assert.Equal("0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef", created.GetProperty("externalId").GetString());
        Assert.Equal("User", created.GetProperty("meta").GetProperty("resourceType").GetString());
        foreach (var filter in new[] { $"userName eq \"{userName.ToUpperInvariant()}\"", $"emails[type eq \"work\"].value eq \"{email}\"" })
            Assert.Equal(id, Assert.Single(await FindAsync(filter)).GetProperty("id").GetString());

        // The same user in the admin API: invited, with an address that nothing proves yet.
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}");
        var user = await Consumer.JsonAsync(read, HttpStatusCode.OK);
        Assert.Equal((email, "invited", false),
            (user.GetProperty("email").GetString(), user.GetProperty("status").GetString(), user.GetProperty("emailVerified").GetBoolean()));
    }

    [Theory]
    // Entra ID today, then with its flag aadOptscim062020; then Okta.
    [InlineData("""{ "op": "Replace", "path": "active", "value": "False" }""")]
    [InlineData("""{ "op": "replace", "path": "active", "value": false }""")]
    [InlineData("""{ "op": "replace", "value": { "active": false } }""")]
    public async Task A_leaver_is_disabled_in_each_form_and_enabled_again(string operation)
    {
        await using var cleanup = _consumer.Cleanup();
        var id = await NewUserAsync(cleanup);

        using var disabled = await PatchAsync(id, operation);
        Assert.False((await ScimJsonAsync(disabled)).GetProperty("active").GetBoolean());
        Assert.Equal("disabled", await StatusAsync(id));
        using var enabled = await PatchAsync(id, """{ "op": "replace", "path": "active", "value": true }""");
        Assert.True((await ScimJsonAsync(enabled)).GetProperty("active").GetBoolean());
        Assert.Equal("invited", await StatusAsync(id));
    }

    [Fact]
    public async Task A_user_whom_a_back_end_disabled_stays_disabled()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = await NewUserAsync(cleanup);
        Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Post, $"users/{id}/disable"));

        using var answer = await PatchAsync(id, """{ "op": "replace", "path": "active", "value": true }""");

        Assert.False((await ScimJsonAsync(answer)).GetProperty("active").GetBoolean());
        Assert.Equal("disabled", await StatusAsync(id));
    }

    [Fact]
    public async Task Several_attributes_are_replaced_at_once_and_unknown_ones_ignored()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = await NewUserAsync(cleanup);
        var email = Consumer.NewEmail();

        using var patched = await PatchAsync(id,
            $$"""{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": "{{email}}" }""",
            """
            {
                "op": "replace",
                "value": {
                    "displayName": "Bjfe",
                    "name.givenName": "Kkom",
                    "name.familyName": "Unua",
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber": "Aklq"
                }
            }
            """);

        var user = await ScimJsonAsync(patched);
        Assert.Equal((email, "Kkom", "Unua"),
            (EmailOf(user), user.GetProperty("name").GetProperty("givenName").GetString(), user.GetProperty("name").GetProperty("familyName").GetString()));
    }

    [Fact]
    public async Task A_whole_user_is_replaced()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = await NewUserAsync(cleanup);
        var email = Consumer.NewEmail();

        using var replaced = await _consumer.ScimAsync(HttpMethod.Put, $"Users/{id}", $$"""
            {
                "schemas": ["{{UserSchema}}"],
                "id": "{{id}}",
                "userName": "{{email}}",
                "name": { "givenName": "Another", "middleName": "Excited", "familyName": "User" },
                "emails": [{ "primary": true, "value": "{{email}}", "type": "work", "display": "{{email}}" }],
                "active": true,
                "groups": [],
                "meta": { "resourceType": "User" }
            }
            """);

        var user = await ScimJsonAsync(replaced);
        Assert.Equal((id, email, email, "Another"),
            (user.GetProperty("id").GetString(), user.GetProperty("userName").GetString(), EmailOf(user), user.GetProperty("name").GetProperty("givenName").GetString()));
        Assert.False(user.TryGetProperty("externalId", out _));
    }

    [Fact]
    public async Task A_taken_name_or_address_is_a_conflict()
    {
        await using var cleanup = _consumer.Cleanup();
        var (userName, email) = (Consumer.Unique("Test_User"), Consumer.NewEmail());
        using var first = await CreateAsync(userName, email);
        await CreatedAsync(cleanup, first);

        foreach (var (takenName, takenEmail) in new[] { (userName, Consumer.NewEmail()), (Consumer.Unique("Test_User"), email) })
        {
            using var refused = await CreateAsync(takenName, takenEmail);
            await RefusedAsync(refused, HttpStatusCode.Conflict, "uniqueness");
        }
    }

    [Fact]
    public async Task A_refused_patch_changes_nothing()
    {
        await using var cleanup = _consumer.Cleanup();
        var id = await NewUserAsync(cleanup);

        using var refused = await PatchAsync(id,
            """{ "op": "replace", "path": "name.givenName", "value": "Changed" }""", """{ "op": "replace", "path": "active", "value": "maybe" }""");

        await RefusedAsync(refused, HttpStatusCode.BadRequest, "invalidValue");
        using var read = await _consumer.ScimAsync(HttpMethod.Get, $"Users/{id}");
        Assert.Equal("givenName", (await ScimJsonAsync(read)).GetProperty("name").GetProperty("givenName").GetString());
    }

    [Fact]
    public async Task A_deleted_user_is_gone_and_their_name_is_free()
    {
        await using var cleanup = _consumer.Cleanup();
        var (userName, email) = (Consumer.Unique("Test_User"), Consumer.NewEmail());
        using var first = await CreateAsync(userName, email);
        var id = (await CreatedAsync(cleanup, first)).GetProperty("id").GetString();

        Consumer.NoContent(await _consumer.ScimAsync(HttpMethod.Delete, $"Users/{id}"));

        using var read = await _consumer.ScimAsync(HttpMethod.Get, $"Users/{id}");
        await RefusedAsync(read, HttpStatusCode.NotFound);
        Assert.Empty(await FindAsync($"userName eq \"{userName}\""));
        using var again = await CreateAsync(userName, email);
        Assert.NotEqual(id, (await CreatedAsync(cleanup, again)).GetProperty("id").GetString());
    }

    [Fact]
    public async Task A_filter_it_does_not_support_is_refused_rather_than_ignored()
    {
        foreach (var filter in new[] { "userName sw \"a\"", "active eq true", "" })
        {
            using var refused = await _consumer.ScimAsync(HttpMethod.Get, $"Users?filter={Uri.EscapeDataString(filter)}");
            await RefusedAsync(refused, HttpStatusCode.BadRequest, "invalidFilter");
        }
    }

    [Fact]
    public async Task The_endpoint_says_what_it_supports()
    {
        using var answer = await _consumer.ScimAsync(HttpMethod.Get, "ServiceProviderConfig");
        var config = await ScimJsonAsync(answer);
        using var types = await _consumer.ScimAsync(HttpMethod.Get, "ResourceTypes");
        using var schemas = await _consumer.ScimAsync(HttpMethod.Get, "Schemas");

        Assert.Equal([true, true, false],
            new[] { "patch", "filter", "bulk" }.Select(name => config.GetProperty(name).GetProperty("supported").GetBoolean()));
        Assert.Contains((await ScimJsonAsync(types)).GetProperty("Resources").EnumerateArray(), type => type.GetProperty("endpoint").GetString() == "/Users");
        Assert.Contains((await ScimJsonAsync(schemas)).GetProperty("Resources").EnumerateArray(), schema => schema.GetProperty("id").GetString() == UserSchema);
    }

    private Task<HttpResponseMessage> CreateAsync(string userName, string email) => _consumer.ScimAsync(HttpMethod.Post, "Users", $$"""
        {
            "schemas": ["{{UserSchema}}", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
            "externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
            "userName": "{{userName}}",
            "active": true,
            "emails": [{ "primary": true, "type": "work", "value": "{{email}}" }],
            "meta": { "resourceType": "User" },
            "name": { "formatted": "givenName familyName", "familyName": "familyName", "givenName": "givenName" },
            "roles": []
        }
        """);

    private async Task<string> NewUserAsync(Consumer.Leftovers cleanup)
    {
        using var response = await CreateAsync(Consumer.Unique("Test_User"), Consumer.NewEmail());
        return (await CreatedAsync(cleanup, response)).GetProperty("id").GetString()!;
    }

    private static async Task<JsonElement> CreatedAsync(Consumer.Leftovers cleanup, HttpResponseMessage response)
    {
        var created = await ScimJsonAsync(response, HttpStatusCode.Created);
        cleanup.User(created.GetProperty("id").GetGuid());
        return created;
    }

    private Task<HttpResponseMessage> PatchAsync(string id, params string[] operations) => _consumer.ScimAsync(HttpMethod.Patch, $"Users/{id}",
        $$"""{ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{{string.Join(',', operations)}}] }""");

    private async Task<List<JsonElement>> FindAsync(string filter)
    {
        using var response = await _consumer.ScimAsync(HttpMethod.Get, $"Users?filter={Uri.EscapeDataString(filter)}");
        var list = await ScimJsonAsync(response);
        var found = list.GetProperty("Resources").EnumerateArray().ToList();
        Assert.Equal(found.Count, list.GetProperty("totalResults").GetInt32());
        return found;
    }

    private async Task<string?> StatusAsync(string id)
    {
        using var read = await _consumer.AdminAsync(HttpMethod.Get, $"users/{id}");
        return (await Consumer.JsonAsync(read, HttpStatusCode.OK)).GetProperty("status").GetString();
    }

    private static string? EmailOf(JsonElement user) => Assert.Single(user.GetProperty("emails").EnumerateArray()).GetProperty("value").GetString();

    private static Task<JsonElement> ScimJsonAsync(HttpResponseMessage response, HttpStatusCode expected = HttpStatusCode.OK) =>
        Consumer.JsonAsync(response, expected, "application/scim+json");

    // An error in SCIM's words (RFC 7644, 3.12), where the status is a text.
    private static async Task RefusedAsync(HttpResponseMessage response, HttpStatusCode expected, string? scimType = null)
    {
        var error = await ScimJsonAsync(response, expected);
        Assert.Equal(((int)expected).ToString(System.Globalization.CultureInfo.InvariantCulture), error.GetProperty("status").GetString());
        if (scimType is not null)
            Assert.Equal(scimType, error.GetProperty("scimType").GetString());
    }
}
