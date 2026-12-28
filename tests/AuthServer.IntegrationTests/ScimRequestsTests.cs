using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The requests that directories send (ADR-0032), as Microsoft's and Okta's documentation write them on 2026-12-28, with addresses and ids
/// of each test's own, and what SCIM 2.0 (RFC 7644) wants in the answers.
/// </summary>
public sealed class ScimRequestsTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Entra_tests_the_connection_with_a_user_who_does_not_exist()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();

        var answer = await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, $"Users?filter=userName+eq+%22{Guid.NewGuid()}%22"));

        Assert.Equal("urn:ietf:params:scim:api:messages:2.0:ListResponse", Assert.Single(answer.GetProperty("schemas").EnumerateArray()).GetString());
        Assert.Equal((0, 1, 0), (answer.GetProperty("totalResults").GetInt32(), answer.GetProperty("startIndex").GetInt32(), answer.GetProperty("itemsPerPage").GetInt32()));
        Assert.Empty(answer.GetProperty("Resources").EnumerateArray());
    }

    [Fact]
    public async Task Entra_creates_reads_changes_disables_and_deletes_a_user()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var (http, unique) = (browser.Http, Guid.NewGuid());

        var creating = await directory.SendAsync(http, HttpMethod.Post, "Users", $$"""
            {
                "schemas": [
                    "urn:ietf:params:scim:schemas:core:2.0:User",
                    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
                "externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
                "userName": "Test_User_{{unique}}",
                "active": true,
                "emails": [{
                    "primary": true,
                    "type": "work",
                    "value": "Test_User_{{unique}}@testuser.com"
                }],
                "meta": {
                    "resourceType": "User"
                },
                "name": {
                    "formatted": "givenName familyName",
                    "familyName": "familyName",
                    "givenName": "givenName"
                },
                "roles": []
            }
            """);
        var created = await Scim.ReadAsync(creating, HttpStatusCode.Created);
        var id = Scim.IdOf(created);
        var location = $"https://localhost{directory.Tenant.Url($"scim/v2/Users/{id}")}";

        Assert.Equal(location, creating.Headers.Location?.OriginalString);
        AssertUser(created, $"Test_User_{unique}", $"Test_User_{unique}@testuser.com", "givenName", "familyName", active: true);
        Assert.Equal("0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef", created.GetProperty("externalId").GetString());
        Assert.Equal("givenName familyName", created.GetProperty("displayName").GetString());
        var meta = created.GetProperty("meta");
        Assert.Equal(("User", location), (meta.GetProperty("resourceType").GetString(), meta.GetProperty("location").GetString()));
        Assert.InRange(meta.GetProperty("created").GetDateTimeOffset(), DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddMinutes(5));
        Assert.False(created.TryGetProperty("roles", out _));

        Assert.Equal(created.GetRawText(), (await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Get, $"Users/{id}"))).GetRawText());
        // Entra ID compares the matching attribute whatever its case.
        Assert.Equal(id, Scim.IdOf(Assert.Single(await directory.FindAsync(http, $"userName eq \"test_user_{unique}\""))));
        Assert.Equal(id, Scim.IdOf(Assert.Single(await directory.FindAsync(http, "externalId eq \"0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef\""))));
        Assert.Equal(id, Scim.IdOf(Assert.Single(await directory.FindAsync(http, $"emails[type eq \"work\"].value eq \"Test_User_{unique}@testuser.com\""))));

        // [Multi-valued properties], then [Single-valued properties].
        var updated = await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Patch, $"Users/{id}", $$"""
            {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [
                        {
                        "op": "Replace",
                        "path": "emails[type eq \"work\"].value",
                        "value": "updatedEmail{{unique}}@microsoft.com"
                        },
                        {
                        "op": "Replace",
                        "path": "name.familyName",
                        "value": "updatedFamilyName"
                        }
                ]
            }
            """));
        AssertUser(updated, $"Test_User_{unique}", $"updatedEmail{unique}@microsoft.com", "givenName", "updatedFamilyName", active: true);
        var renamed = await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Patch, $"Users/{id}", $$"""
            {
                "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
                "Operations": [{
                    "op": "Replace",
                    "path": "userName",
                    "value": "{{unique}}@testuser.com"
                }]
            }
            """));
        AssertUser(renamed, $"{unique}@testuser.com", $"updatedEmail{unique}@microsoft.com", "givenName", "updatedFamilyName", active: true);

        var disabled = await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Patch, $"Users/{id}", """
            {
                "Operations": [
                    {
                        "op": "Replace",
                        "path": "active",
                        "value": false
                    }
                ],
                "schemas": [
                    "urn:ietf:params:scim:api:messages:2.0:PatchOp"
                ]
            }
            """));
        AssertUser(disabled, $"{unique}@testuser.com", $"updatedEmail{unique}@microsoft.com", "givenName", "updatedFamilyName", active: false);
        // "The user should be returned regardless of whether they're active or inactive."
        Assert.False(Assert.Single(await directory.FindAsync(http, $"userName eq \"{unique}@testuser.com\"")).GetProperty("active").GetBoolean());

        var deleted = await directory.SendAsync(http, HttpMethod.Delete, $"Users/{id}");
        Assert.Equal((HttpStatusCode.NoContent, ""), (deleted.StatusCode, await deleted.Content.ReadAsStringAsync(Cancellation)));
        await Scim.RefusedAsync(await directory.SendAsync(http, HttpMethod.Get, $"Users/{id}"), HttpStatusCode.NotFound);
        await Scim.RefusedAsync(await directory.SendAsync(http, HttpMethod.Delete, $"Users/{id}"), HttpStatusCode.NotFound);
        Assert.Empty(await directory.FindAsync(http, $"userName eq \"{unique}@testuser.com\""));
    }

    [Theory]
    // The default today, then with the flag aadOptscim062020, which is to become the default.
    [InlineData("""{ "op": "Replace", "path": "active", "value": "False" }""")]
    [InlineData("""{ "op": "replace", "path": "active", "value": false }""")]
    // Okta's, for a user it deactivates.
    [InlineData("""{ "op": "replace", "value": { "active": false } }""")]
    public async Task Each_way_to_disable_a_user_works(string operation)
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test"));

        var disabled = await Scim.ReadAsync(await directory.PatchAsync(browser.Http, id, operation));

        Assert.False(disabled.GetProperty("active").GetBoolean());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Entra_replaces_several_attributes_at_once(bool withFlag)
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var created = await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test");
        var email = $"{TestData.Unique("TestMhvaes")}@test.microsoft.com";

        var changed = await Scim.ReadAsync(await directory.PatchAsync(browser.Http, Scim.IdOf(created), withFlag
            ? [
                $$"""{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": "{{email}}" }""",
                """
                {
                    "op": "replace",
                    "value": {
                        "displayName": "Bjfe",
                        "name.givenName": "Kkom",
                        "name.familyName": "Unua",
                        "externalId": "Eqpj",
                        "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber": "Aklq"
                    }
                }
                """,
            ]
            : [
                """{ "op": "Replace", "path": "displayName", "value": "Pvlo" }""",
                $$"""{ "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "{{email}}" }""",
                """{ "op": "Replace", "path": "name.givenName", "value": "Kkom" }""",
                """{ "op": "Replace", "path": "name.familyName", "value": "Unua" }""",
                """{ "op": "Replace", "path": "externalId", "value": "Eqpj" }""",
                """{ "op": "Replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber", "value": "Eqpj" }""",
            ]));

        AssertUser(changed, created.GetProperty("userName").GetString()!, email, "Kkom", "Unua", active: true);
        Assert.Equal(("Eqpj", "Kkom Unua"), (changed.GetProperty("externalId").GetString(), changed.GetProperty("displayName").GetString()));
    }

    // Okta can't sign in here yet (ADR-0032), but its requests are the other usual ones, and other directories send the same.
    [Fact]
    public async Task Okta_creates_a_user_with_a_password_that_is_ignored_and_replaces_them_whole()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var (http, email, password) = (browser.Http, $"{TestData.Unique("test.user")}@okta.local", TestData.Unique("1mz050nq"));

        Assert.Empty(await directory.FindAsync(http, $"userName eq \"{email}\""));
        var created = await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Post, "Users", $$"""
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "userName": "{{email}}",
                "name": {
                    "givenName": "Test",
                    "familyName": "User"
                },
                "emails": [{
                    "primary": true,
                    "value": "{{email}}",
                    "type": "work"
                }],
                "displayName": "Test User",
                "locale": "en-US",
                "externalId": "00ujl29u0le5T6Aj10h7",
                "groups": [],
                "password": "{{password}}",
                "active": true
            }
            """), HttpStatusCode.Created);
        var id = Scim.IdOf(created);
        var replaced = await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Put, $"Users/{id}", $$"""
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User"],
                "id": "{{id}}",
                "userName": "{{email}}",
                "name": {
                    "givenName": "Another",
                    "middleName": "Excited",
                    "familyName": "User"
                },
                "emails": [{
                    "primary": true,
                    "value": "{{email}}",
                    "type": "work",
                    "display": "{{email}}"
                }],
                "active": false,
                "groups": [],
                "meta": {
                    "resourceType": "User"
                }
            }
            """));

        AssertUser(replaced, email, email, "Another", "User", active: false);
        // Left out, so cleared.
        Assert.False(replaced.TryGetProperty("externalId", out _));
        Assert.DoesNotContain(password, created.GetRawText());
        Assert.False(factory.Logs.Contains(password));
        // The password opened nothing: the account has none.
        Assert.Null(await factory.UseAsync<Microsoft.AspNetCore.Identity.UserManager<AuthServer.Core.Users.User>, string?>(directory.Tenant,
            async users => (await users.FindByIdAsync(id.ToString()))!.PasswordHash));
    }

    [Fact]
    public async Task Every_user_of_the_tenant_is_listed_once_page_by_page()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var made = new List<Guid>();
        foreach (var index in Enumerable.Range(0, 5))
        {
            // Users that a directory made, and users that were there.
            made.Add(index % 2 == 0
                ? Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test"))
                : (await factory.CreateUserAsync(directory.Tenant, isAdministrator: index == 3)).Id);
        }

        async Task<(List<Guid> Ids, int Total, int Start)> PageAsync(string query)
        {
            var page = await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, $"Users{query}"));
            var ids = page.GetProperty("Resources").EnumerateArray().Select(Scim.IdOf).ToList();
            Assert.Equal(ids.Count, page.GetProperty("itemsPerPage").GetInt32());
            return (ids, page.GetProperty("totalResults").GetInt32(), page.GetProperty("startIndex").GetInt32());
        }

        var pages = new[] { await PageAsync("?startIndex=1&count=2"), await PageAsync("?startIndex=3&count=2"), await PageAsync("?startIndex=5&count=2") };

        Assert.Equal(made.Order(), pages.SelectMany(page => page.Ids).Order());
        Assert.All(pages, page => Assert.Equal(5, page.Total));
        Assert.Equal([1, 3, 5], pages.Select(page => page.Start));
        Assert.Equal(5, (await PageAsync("")).Ids.Count);
        var (none, total, _) = await PageAsync("?count=0");
        Assert.Equal((0, 5), (none.Count, total));
        Assert.Equal((0, 5), ((await PageAsync("?startIndex=6")).Ids.Count, total));
    }

    [Fact]
    public async Task A_user_without_a_directory_goes_by_their_address_and_shows_no_external_id()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant, language: "fr");
        using var browser = factory.CreateBrowser();

        var found = Assert.Single(await directory.FindAsync(browser.Http, $"userName eq \"{user.Email!.ToUpperInvariant()}\""));

        AssertUser(found, user.Email, user.Email, "Ada", "Lovelace", active: true);
        Assert.Equal(user.Id, Scim.IdOf(found));
        Assert.Equal("fr", found.GetProperty("preferredLanguage").GetString());
        Assert.False(found.TryGetProperty("externalId", out _));
    }

    [Fact]
    public async Task An_answer_holds_only_the_attributes_that_were_asked_for()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test"));

        var one = await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, $"Users/{id}?attributes=userName,name.givenName"));
        var list = await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, "Users?excludedAttributes=emails,name,meta,displayName,externalId"));

        Assert.Equal(["schemas", "id", "userName", "name"], one.EnumerateObject().Select(member => member.Name));
        Assert.Equal("givenName", Assert.Single(one.GetProperty("name").EnumerateObject()).Name);
        Assert.Equal(["schemas", "id", "userName", "active"],
            Assert.Single(list.GetProperty("Resources").EnumerateArray()).EnumerateObject().Select(member => member.Name));
    }

    [Fact]
    public async Task The_server_says_what_it_supports()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        async Task<JsonElement> GetAsync(string path) => await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, path));

        var config = await GetAsync("ServiceProviderConfig");
        var types = await GetAsync("ResourceTypes");
        var schemas = await GetAsync("Schemas");

        Assert.Equal([true, true, false, false, false, false],
            new[] { "patch", "filter", "bulk", "changePassword", "sort", "etag" }.Select(name => config.GetProperty(name).GetProperty("supported").GetBoolean()));
        Assert.Equal(200, config.GetProperty("filter").GetProperty("maxResults").GetInt32());
        Assert.Equal("oauthbearertoken", Assert.Single(config.GetProperty("authenticationSchemes").EnumerateArray()).GetProperty("type").GetString());
        var type = Assert.Single(types.GetProperty("Resources").EnumerateArray());
        Assert.Equal(("User", "/Users", Scim.UserSchema),
            (type.GetProperty("id").GetString(), type.GetProperty("endpoint").GetString(), type.GetProperty("schema").GetString()));
        var schema = Assert.Single(schemas.GetProperty("Resources").EnumerateArray());
        Assert.Equal(["userName", "name", "displayName", "emails", "preferredLanguage", "active"],
            schema.GetProperty("attributes").EnumerateArray().Select(attribute => attribute.GetProperty("name").GetString()));
        // Each at its own address too.
        foreach (var (resource, path) in new[] { (config, "ServiceProviderConfig"), (type, "ResourceTypes/User"), (schema, $"Schemas/{Scim.UserSchema}") })
        {
            Assert.Equal($"https://localhost{directory.Tenant.Url($"scim/v2/{path}")}", resource.GetProperty("meta").GetProperty("location").GetString());
            Assert.Equal(resource.GetRawText(), (await GetAsync(path)).GetRawText());
        }
    }

    [Theory]
    [InlineData("GET", "Groups")]
    [InlineData("GET", "Groups?excludedAttributes=members&filter=displayName%20eq%20%22a%22")]
    [InlineData("POST", "Bulk")]
    [InlineData("GET", "Me")]
    [InlineData("POST", "Users/.search")]
    [InlineData("POST", ".search")]
    [InlineData("DELETE", "Users")]
    [InlineData("GET", "")]
    [InlineData("GET", "Users/5171a35d82074e068ce2")]
    public async Task What_is_not_there_answers_404_in_SCIMs_words(string method, string path)
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();

        await Scim.RefusedAsync(await directory.SendAsync(browser.Http, new HttpMethod(method), path), HttpStatusCode.NotFound);
    }

    [Theory]
    [InlineData("Users?filter=displayName%20co%20%22secret-words%22", "invalidFilter")]
    [InlineData("Users?filter=", "invalidFilter")]
    [InlineData("Users?startIndex=secret-words", "invalidValue")]
    public async Task A_wrong_query_is_refused_without_quoting_it(string path, string scimType)
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();

        var detail = await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, path), HttpStatusCode.BadRequest, scimType);

        Assert.DoesNotContain("secret-words", detail);
    }

    [Fact]
    public async Task A_body_is_read_as_scim_or_plain_json_and_nothing_else()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test"));
        const string patch = """{ "Operations": [{ "op": "replace", "path": "name.givenName", "value": "Grace" }] }""";

        var plain = await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Patch, $"Users/{id}", patch, "application/json"));

        Assert.Equal("Grace", plain.GetProperty("name").GetProperty("givenName").GetString());
        await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Patch, $"Users/{id}", patch, "text/plain"), HttpStatusCode.UnsupportedMediaType);
        await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Post, "Users"), HttpStatusCode.UnsupportedMediaType);
        await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Post, "Users", "{ not json"), HttpStatusCode.BadRequest, "invalidSyntax");
        // Half of a character: System.Text.Json throws when it's read.
        await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Post, "Users", """{ "userName": "\ud800@example.test" }"""), HttpStatusCode.BadRequest, "invalidSyntax");
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_body_too_large_for_one_user_is_refused_whether_it_says_its_size_or_not(bool saysItsSize)
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test"));
        const string start = """{ "Operations": [{ "op": "replace", "path": "name.givenName", "value": "Grace" }], "more": [""", end = "] }";
        string Body(int size) => start + new string(' ', size - start.Length - end.Length) + end;

        async Task<HttpResponseMessage> SendAsync(int size)
        {
            var request = new HttpRequestMessage(HttpMethod.Patch, directory.Tenant.Url($"scim/v2/Users/{id}"))
            {
                Content = new StringContent(Body(size), Encoding.UTF8, Scim.ContentType),
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", directory.Token);
            request.Headers.TransferEncodingChunked = !saysItsSize;
            return await browser.Http.SendAsync(request, Cancellation);
        }

        await Scim.RefusedAsync(await SendAsync((256 * 1024) + 1), HttpStatusCode.RequestEntityTooLarge);
        Assert.Equal("Ada", (await factory.StoredUserAsync(directory.Tenant, id))!.FirstName);
        await Scim.ReadAsync(await SendAsync(256 * 1024));
    }

    private static void AssertUser(JsonElement user, string userName, string email, string givenName, string familyName, bool active)
    {
        Assert.Equal(Scim.UserSchema, Assert.Single(user.GetProperty("schemas").EnumerateArray()).GetString());
        Assert.Equal((userName, active), (user.GetProperty("userName").GetString(), user.GetProperty("active").GetBoolean()));
        var name = user.GetProperty("name");
        Assert.Equal((givenName, familyName), (name.GetProperty("givenName").GetString(), name.GetProperty("familyName").GetString()));
        var address = Assert.Single(user.GetProperty("emails").EnumerateArray());
        Assert.Equal((email, "work", true),
            (address.GetProperty("value").GetString(), address.GetProperty("type").GetString(), address.GetProperty("primary").GetBoolean()));
    }
}
