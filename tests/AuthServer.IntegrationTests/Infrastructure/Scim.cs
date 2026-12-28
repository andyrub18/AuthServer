using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using AuthServer.Core.Clients;
using AuthServer.Core.Directories;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>A tenant's directory (ADR-0032): the service client that it calls with, and that client's token.</summary>
public sealed record TestDirectory(TestTenant Tenant, TestClient Client, string Token);

/// <summary>Calls the SCIM endpoint as a directory does: a bearer token, and SCIM's JSON written out as directories send it.</summary>
public static class Scim
{
    public const string UserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
    public const string ContentType = "application/scim+json";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>A directory of <paramref name="tenant"/>, or of a new one. Its token was asked for without a scope, as Entra ID does.</summary>
    public static async Task<TestDirectory> CreateDirectoryAsync(this AuthServerFactory factory, TestTenant? tenant = null)
    {
        tenant ??= await factory.CreateTenantAsync();
        var client = await factory.CreateServiceClientAsync(tenant, AdminScopes.ScimManage);
        using var browser = factory.CreateBrowser();
        return new TestDirectory(tenant, client, await Oidc.ClientCredentialsAsync(browser.Http, client, scope: null));
    }

    public static Task<HttpResponseMessage> SendAsync(
        this TestDirectory directory, HttpClient http, HttpMethod method, string path, string? json = null, string contentType = ContentType)
    {
        var request = new HttpRequestMessage(method, directory.Tenant.Url($"scim/v2/{path}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", directory.Token);
        if (json is not null)
            request.Content = new StringContent(json, Encoding.UTF8, contentType);
        return http.SendAsync(request, Cancellation);
    }

    /// <summary>The body of a success, in SCIM's content type and never cached.</summary>
    public static async Task<JsonElement> ReadAsync(HttpResponseMessage response, HttpStatusCode expected = HttpStatusCode.OK)
    {
        var text = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.True(response.StatusCode == expected, $"Expected {(int)expected}, got {(int)response.StatusCode}: {text}");
        Assert.Equal(ContentType, response.Content.Headers.ContentType?.MediaType);
        Assert.True(response.Headers.CacheControl?.NoStore);
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    /// <summary>Checks a refusal in SCIM's words (RFC 7644, 3.12) and returns its <c>detail</c>.</summary>
    public static async Task<string> RefusedAsync(HttpResponseMessage response, HttpStatusCode expected, string? scimType = null)
    {
        var error = await ReadAsync(response, expected);
        Assert.Equal("urn:ietf:params:scim:api:messages:2.0:Error", Assert.Single(error.GetProperty("schemas").EnumerateArray()).GetString());
        // The status is a text here.
        Assert.Equal(((int)expected).ToString(System.Globalization.CultureInfo.InvariantCulture), error.GetProperty("status").GetString());
        Assert.Equal(scimType, error.TryGetProperty("scimType", out var type) ? type.GetString() : null);
        return error.GetProperty("detail").GetString()!;
    }

    public static async Task<JsonElement> CreateUserAsync(
        this TestDirectory directory, HttpClient http, string email, string? userName = null, string? externalId = null, bool active = true) =>
        await ReadAsync(await directory.SendAsync(http, HttpMethod.Post, "Users", JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["schemas"] = new[] { UserSchema },
            ["userName"] = userName ?? email,
            ["externalId"] = externalId ?? TestData.Unique("ext"),
            ["name"] = new { givenName = "Ada", familyName = "Lovelace" },
            ["emails"] = new[] { new { value = email, type = "work", primary = true } },
            ["active"] = active,
        })), HttpStatusCode.Created);

    /// <summary>A <c>PATCH</c> with these operations.</summary>
    public static Task<HttpResponseMessage> PatchAsync(this TestDirectory directory, HttpClient http, Guid userId, params string[] operations) =>
        directory.SendAsync(http, HttpMethod.Patch, $"Users/{userId}",
            $$"""{ "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], "Operations": [{{string.Join(',', operations)}}] }""");

    public static async Task<bool> SetActiveAsync(this TestDirectory directory, HttpClient http, Guid userId, bool active) =>
        (await ReadAsync(await directory.PatchAsync(http, userId, $$"""{ "op": "replace", "path": "active", "value": {{(active ? "true" : "false")}} }""")))
            .GetProperty("active").GetBoolean();

    /// <summary>The users that a filter finds. The filter is escaped, as directories send it.</summary>
    public static async Task<List<JsonElement>> FindAsync(this TestDirectory directory, HttpClient http, string filter)
    {
        var list = await ReadAsync(await directory.SendAsync(http, HttpMethod.Get, $"Users?filter={Uri.EscapeDataString(filter)}"));
        var found = list.GetProperty("Resources").EnumerateArray().ToList();
        Assert.Equal((found.Count, found.Count), (list.GetProperty("totalResults").GetInt32(), list.GetProperty("itemsPerPage").GetInt32()));
        return found;
    }

    public static Task<DirectoryLink?> LinkOfAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<IDirectoryStore, DirectoryLink?>(tenant, store => store.FindAsync(userId, Cancellation));

    public static Guid IdOf(JsonElement user) => user.GetProperty("id").GetGuid();

    public static string? EmailOf(JsonElement user) => Assert.Single(user.GetProperty("emails").EnumerateArray()).GetProperty("value").GetString();
}
