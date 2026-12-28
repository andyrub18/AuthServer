using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>
/// What a product's back end does, over HTTP only (ADR-0008): tokens from the tenant's token endpoint, then the admin API with a bearer
/// token, reading the members it needs and nothing else. Names and codes are written out here as a consumer writes them: they are the
/// contract, so the suite never takes them from the server's code.
/// </summary>
public sealed partial class Consumer(ContractServer server)
{
    public const string AdminAudience = "authserver-admin";
    public const string UsersRead = "admin.users.read";
    public const string UsersManage = "admin.users.manage";
    public const string AuditRead = "admin.audit.read";
    public const string ClientsManage = "admin.clients.manage";
    public const string TenantsManage = "admin.tenants.manage";
    public const string TenantManage = "admin.tenant.manage";
    public const string ConnectionsManage = "admin.connections.manage";
    public const string ScimManage = "admin.scim.manage";

    private const string AllScopes = $"{UsersManage} {AuditRead} {ClientsManage}";

    // One token per client, scope and tenant for the whole run, as a back end caches its token.
    private static readonly ConcurrentDictionary<(string ClientId, string? Scope, string Tenant), Task<string>> Tokens = new();

    public static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public ContractServer Server => server;

    public static string Unique(string prefix) => $"{prefix}-{Guid.NewGuid():N}";

    /// <summary>A new address at <c>example.test</c>, a domain that never receives mail (RFC 2606).</summary>
    public static string NewEmail() => $"{Unique("contract")}@example.test";

    /// <summary>The suite's own token, with every scope it was given, or with <paramref name="scope"/> only.</summary>
    public Task<string> AdminTokenAsync(string scope = AllScopes) => CachedTokenAsync(server.Client, scope, server.Tenant);

    /// <summary>An operators' token with <c>admin.tenants.manage</c>, from the operators' tenant.</summary>
    public Task<string> OperatorTokenAsync() =>
        CachedTokenAsync(server.Operator ?? throw new InvalidOperationException("No operators' client was given."), TenantsManage, ContractServer.SystemTenant);

    /// <summary>A new token through the client credentials grant: 200, with an access token.</summary>
    public async Task<string> TokenAsync(ContractCredentials client, string? scope, string? tenant = null)
    {
        using var response = await ClientCredentialsAsync(client, scope, tenant);
        var body = await JsonAsync(response, HttpStatusCode.OK);
        Assert.Equal("Bearer", body.GetProperty("token_type").GetString(), ignoreCase: true);
        return body.GetProperty("access_token").GetString()!;
    }

    public Task<HttpResponseMessage> ClientCredentialsAsync(ContractCredentials client, string? scope, string? tenant = null) =>
        PostAsClientAsync("connect/token", client, tenant,
            scope is null ? [("grant_type", "client_credentials")] : [("grant_type", "client_credentials"), ("scope", scope)]);

    /// <summary>Posts a form to one of the tenant's endpoints with the client's id and secret in the body (client_secret_post).</summary>
    public Task<HttpResponseMessage> PostAsClientAsync(
        string endpoint, ContractCredentials client, string? tenant, params IEnumerable<(string Name, string Value)> fields)
    {
        var form = fields.Append(("client_id", client.ClientId)).Append(("client_secret", client.Secret));
        return server.Http.PostAsync(
            server.Url(endpoint, tenant), new FormUrlEncodedContent(form.Select(field => KeyValuePair.Create(field.Item1, field.Item2))), Cancellation);
    }

    /// <summary>
    /// Calls the admin API of the suite's tenant (or <paramref name="tenant"/>) with the suite's token, or <paramref name="token"/>.
    /// A string body is sent as JSON text, an <see cref="HttpContent"/> as it is, anything else serialized as JSON.
    /// </summary>
    public async Task<HttpResponseMessage> AdminAsync(
        HttpMethod method, string path, object? body = null, string? token = null, string? tenant = null, bool anonymous = false)
    {
        using var request = new HttpRequestMessage(method, server.Url($"api/admin/v1/{path.TrimStart('/')}", tenant));
        if (!anonymous)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token ?? await AdminTokenAsync());
        request.Content = body switch
        {
            null => null,
            HttpContent content => content,
            string json => new StringContent(json, Encoding.UTF8, "application/json"),
            _ => JsonContent.Create(body),
        };
        return await server.Http.SendAsync(request, Cancellation);
    }

    /// <summary>Calls the tenant's SCIM endpoint (ADR-0032) as a directory does, with the suite's token for it, or <paramref name="token"/>.</summary>
    public async Task<HttpResponseMessage> ScimAsync(HttpMethod method, string path, string? json = null, string? token = null)
    {
        using var request = new HttpRequestMessage(method, server.Url($"scim/v2/{path}"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token ?? await AdminTokenAsync(ScimManage));
        request.Content = json is null ? null : new StringContent(json, Encoding.UTF8, "application/scim+json");
        return await server.Http.SendAsync(request, Cancellation);
    }

    /// <summary>A JSON merge patch body (RFC 7396).</summary>
    public static StringContent MergePatch(string json) => new(json, Encoding.UTF8, "application/merge-patch+json");

    /// <summary>Checks the status and that the answer is JSON, never cached, and returns its body.</summary>
    public static async Task<JsonElement> JsonAsync(HttpResponseMessage response, HttpStatusCode expected, string contentType = "application/json")
    {
        var text = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.True(response.StatusCode == expected, $"Expected {(int)expected}, got {(int)response.StatusCode}: {Shown(text)}");
        Assert.Equal(contentType, response.Content.Headers.ContentType?.MediaType);
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    /// <summary>
    /// Checks a failure: an RFC 9457 problem as <c>application/problem+json</c>, whose <c>status</c> matches the answer's and whose
    /// <c>code</c> is <paramref name="code"/>. Returns its body.
    /// </summary>
    public static async Task<JsonElement> ProblemAsync(HttpResponseMessage response, HttpStatusCode expected, string code)
    {
        var text = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.True(response.StatusCode == expected, $"Expected {(int)expected} {code}, got {(int)response.StatusCode}: {Shown(text)}");
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = JsonDocument.Parse(text).RootElement.Clone();
        Assert.Equal((int)expected, problem.GetProperty("status").GetInt32());
        Assert.Equal(code, problem.GetProperty("code").GetString());
        Assert.Equal(JsonValueKind.String, problem.GetProperty("title").ValueKind);
        return problem;
    }

    /// <summary>Checks an empty success: 204. Disposes the answer.</summary>
    public static void NoContent(HttpResponseMessage response)
    {
        using (response)
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
    }

    /// <summary>The <c>error</c> of an OAuth 2.0 error answer (RFC 6749, section 5.2).</summary>
    public static async Task<string?> OAuthErrorAsync(HttpResponseMessage response)
    {
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return document.RootElement.GetProperty("error").GetString();
    }

    /// <summary>A list's <c>items</c>.</summary>
    public static IEnumerable<JsonElement> Items(JsonElement list) => list.GetProperty("items").EnumerateArray();

    /// <summary>The strings of an array member.</summary>
    public static List<string> Strings(JsonElement element, string member) =>
        [.. element.GetProperty(member).EnumerateArray().Select(item => item.GetString()!)];

    /// <summary>
    /// A body as a failure message shows it: without tokens or secrets, since a remote run's output can end up in a consumer's CI logs.
    /// </summary>
    public static string Shown(string body) => SecretMember().Replace(body, "\"$1\":\"[redacted]\"");

    [GeneratedRegex("\"(access_token|refresh_token|id_token|token|client_secret|clientSecret)\"\\s*:\\s*\"[^\"]*\"")]
    private static partial Regex SecretMember();

    /// <summary>Removes what a test made when it ends, as far as the API allows: users are erased, clients, scopes and connections deleted.</summary>
    public Leftovers Cleanup() => new(this);

    private Task<string> CachedTokenAsync(ContractCredentials client, string scope, string tenant) =>
        Tokens.GetOrAdd((client.ClientId, scope, tenant), _ => TokenAsync(client, scope, tenant));

    /// <summary>
    /// What a test made, removed when it ends: users erased, clients, scopes and connections deleted. Every removal is tried, and one that fails
    /// becomes a warning rather than an exception, so it never hides why the test failed. Deletion has tests of its own.
    /// </summary>
    public sealed class Leftovers(Consumer consumer) : IAsyncDisposable
    {
        // In this order: a scope a client is allowed isn't deleted.
        private static readonly string[] Collections = ["users", "clients", "scopes", "connections"];

        private readonly ConcurrentDictionary<string, ConcurrentBag<string>> _made = new();

        public Guid User(Guid id)
        {
            Remember("users", id.ToString());
            return id;
        }

        public string Client(string id) => Remember("clients", id);

        public string Scope(string id) => Remember("scopes", id);

        /// <summary>
        /// Checks that a POST to <paramref name="collection"/> answered 201, and returns its body. Whatever the status, what a success
        /// made is removed at the end, so a server that answers wrongly is cleaned up all the same.
        /// </summary>
        public async Task<JsonElement> CreatedAsync(HttpResponseMessage response, string collection)
        {
            await RememberWhatItMadeAsync(response, collection);
            return await JsonAsync(response, HttpStatusCode.Created);
        }

        /// <summary>Checks a refused POST to <paramref name="collection"/>. Should it have made something after all, that is removed too.</summary>
        public async Task<JsonElement> RefusedAsync(HttpResponseMessage response, string collection, HttpStatusCode expected, string code)
        {
            await RememberWhatItMadeAsync(response, collection);
            return await ProblemAsync(response, expected, code);
        }

        public async ValueTask DisposeAsync()
        {
            foreach (var collection in Collections)
            {
                if (!_made.TryGetValue(collection, out var ids))
                    continue;

                var token = await consumer.AdminTokenAsync(collection == "connections" ? ConnectionsManage : AllScopes);
                foreach (var id in ids)
                {
                    // A 404: the test removed it already.
                    using var response = await consumer.AdminAsync(HttpMethod.Delete, $"{collection}/{id}", token: token);
                    if (response.StatusCode is not (HttpStatusCode.NoContent or HttpStatusCode.NotFound))
                        TestContext.Current.AddWarning(
                            $"The suite couldn't remove {collection}/{id} ({(int)response.StatusCode}): remove it in the tenant's console.");
                }
            }
        }

        private async Task RememberWhatItMadeAsync(HttpResponseMessage response, string collection)
        {
            if (!response.IsSuccessStatusCode)
                return;

            try
            {
                using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
                if (body.RootElement is { ValueKind: JsonValueKind.Object } root && root.TryGetProperty("id", out var id)
                    && id.ValueKind == JsonValueKind.String)
                    Remember(collection, id.GetString()!);
            }
            catch (JsonException)
            {
                // Not JSON: the check that follows says so.
            }
        }

        private string Remember(string collection, string id)
        {
            _made.GetOrAdd(collection, _ => []).Add(id);
            return id;
        }
    }
}
