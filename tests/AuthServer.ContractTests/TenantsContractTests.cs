using System.Net;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>
/// Tenants (ADR-0007), as an operators' service client manages them from the operators' tenant with <c>admin.tenants.manage</c>.
/// Skipped unless the suite is given such a client. Tenants aren't deleted: the ones it makes are left suspended.
/// </summary>
public sealed class TenantsContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task A_tenant_is_created_with_its_first_administrator_and_its_own_issuer()
    {
        var slug = NewSlug();

        using var response = await OperatorAsync(HttpMethod.Post, "tenants", new
        {
            slug,
            displayName = "Contract tenant",
            administrator = new { email = Consumer.NewEmail(), firstName = "First", lastName = "Administrator" },
        });
        var tenant = await CreatedAsync(response);
        var id = tenant.GetProperty("id").GetGuid();
        try
        {
            using var read = await OperatorAsync(HttpMethod.Get, $"tenants/{id}");
            using var discovery = await server.Http.GetAsync(server.Url(".well-known/openid-configuration", slug), Consumer.Cancellation);

            Assert.EndsWith($"/api/admin/v1/tenants/{id}", response.Headers.Location?.OriginalString);
            foreach (var answer in new[] { tenant, await Consumer.JsonAsync(read, HttpStatusCode.OK) })
            {
                Assert.Equal(slug, answer.GetProperty("slug").GetString());
                Assert.Equal("Contract tenant", answer.GetProperty("displayName").GetString());
                Assert.Equal("closed", answer.GetProperty("signUp").GetString());
                Assert.Equal("active", answer.GetProperty("status").GetString());
                Assert.Equal(server.Issuer(slug), answer.GetProperty("issuer").GetString());
                Assert.Equal(JsonValueKind.String, answer.GetProperty("createdAt").ValueKind);
            }

            Assert.Equal(server.Issuer(slug), (await Consumer.JsonAsync(discovery, HttpStatusCode.OK)).GetProperty("issuer").GetString());
        }
        finally
        {
            await SuspendAsync(id);
        }
    }

    [Fact]
    public async Task A_suspended_tenant_s_endpoints_are_gone_until_it_is_active_again()
    {
        var slug = NewSlug();
        var id = await CreateAsync(slug);
        var discovery = server.Url(".well-known/openid-configuration", slug);

        using var suspended = await OperatorAsync(HttpMethod.Patch, $"tenants/{id}", Consumer.MergePatch("{\"status\":\"suspended\"}"));
        using var whileSuspended = await server.Http.GetAsync(discovery, Consumer.Cancellation);
        using var reactivated = await OperatorAsync(HttpMethod.Patch, $"tenants/{id}", Consumer.MergePatch("{\"status\":\"active\"}"));
        using var whileActive = await server.Http.GetAsync(discovery, Consumer.Cancellation);
        await SuspendAsync(id);

        Assert.Equal("suspended", (await Consumer.JsonAsync(suspended, HttpStatusCode.OK)).GetProperty("status").GetString());
        Assert.Equal(HttpStatusCode.NotFound, whileSuspended.StatusCode);
        Assert.Equal("active", (await Consumer.JsonAsync(reactivated, HttpStatusCode.OK)).GetProperty("status").GetString());
        Assert.Equal(HttpStatusCode.OK, whileActive.StatusCode);
    }

    [Fact]
    public async Task A_merge_patch_changes_the_display_name_and_sign_up()
    {
        var id = await CreateAsync(NewSlug());
        try
        {
            using var response = await OperatorAsync(HttpMethod.Patch, $"tenants/{id}",
                Consumer.MergePatch("{\"displayName\":\"Renamed tenant\",\"signUp\":\"open\"}"));

            var tenant = await Consumer.JsonAsync(response, HttpStatusCode.OK);
            Assert.Equal("Renamed tenant", tenant.GetProperty("displayName").GetString());
            Assert.Equal("open", tenant.GetProperty("signUp").GetString());
            Assert.Equal("active", tenant.GetProperty("status").GetString());
        }
        finally
        {
            await SuspendAsync(id);
        }
    }

    // Which themes a server has is its operators' choice (ADR-0037): none may be named as below, and none is always one.
    [Fact]
    public async Task A_tenant_has_no_theme_until_an_operator_picks_one_that_the_server_has()
    {
        var id = await CreateAsync(NewSlug());
        try
        {
            using var unknown = await OperatorAsync(HttpMethod.Patch, $"tenants/{id}", Consumer.MergePatch("{\"theme\":\"no-theme-has-this-name\"}"));
            using var none = await OperatorAsync(HttpMethod.Patch, $"tenants/{id}", Consumer.MergePatch("{\"theme\":null}"));

            await Consumer.ProblemAsync(unknown, HttpStatusCode.BadRequest, "validation_failed");
            Assert.Equal(JsonValueKind.Null, (await Consumer.JsonAsync(none, HttpStatusCode.OK)).GetProperty("theme").ValueKind);
        }
        finally
        {
            await SuspendAsync(id);
        }
    }

    [Fact]
    public async Task A_slug_is_taken_once()
    {
        var slug = NewSlug();
        var id = await CreateAsync(slug);
        try
        {
            using var again = await OperatorAsync(HttpMethod.Post, "tenants",
                new { slug, displayName = "Again", administrator = new { email = Consumer.NewEmail() } });

            await RefusedAsync(again, HttpStatusCode.Conflict, "tenant.slug_taken");
        }
        finally
        {
            await SuspendAsync(id);
        }
    }

    [Theory]
    [InlineData("Upper-Case")]
    [InlineData("-leading-dash")]
    [InlineData("a")]
    [InlineData("with space")]
    [InlineData(ContractServer.SystemTenant)]
    public async Task An_invalid_or_reserved_slug_is_refused(string slug)
    {
        using var response = await OperatorAsync(HttpMethod.Post, "tenants",
            new { slug, displayName = "Invalid", administrator = new { email = Consumer.NewEmail() } });

        await RefusedAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task Tenants_come_a_page_at_a_time()
    {
        using var first = await OperatorAsync(HttpMethod.Get, "tenants?limit=1");
        var firstPage = await Consumer.JsonAsync(first, HttpStatusCode.OK);
        using var second = await OperatorAsync(HttpMethod.Get, $"tenants?limit=1&cursor={firstPage.GetProperty("next").GetGuid()}");
        var secondPage = await Consumer.JsonAsync(second, HttpStatusCode.OK);

        var firstTenant = Assert.Single(firstPage.GetProperty("items").EnumerateArray());
        var secondTenant = Assert.Single(secondPage.GetProperty("items").EnumerateArray());
        Assert.NotEqual(firstTenant.GetProperty("id").GetGuid(), secondTenant.GetProperty("id").GetGuid());
    }

    [Fact]
    public async Task An_unknown_tenant_answers_404()
    {
        using var response = await OperatorAsync(HttpMethod.Get, $"tenants/{Guid.NewGuid()}");

        await Consumer.ProblemAsync(response, HttpStatusCode.NotFound, "tenant.not_found");
    }

    // The operators' token is the operators' tenant's: another tenant's admin API doesn't know it.
    [Fact]
    public async Task An_operators_token_is_refused_in_another_tenant()
    {
        RequireOperator();

        using var response = await _consumer.AdminAsync(HttpMethod.Get, "tenants", token: await _consumer.OperatorTokenAsync());

        await Consumer.ProblemAsync(response, HttpStatusCode.Unauthorized, "unauthorized");
    }

    private void RequireOperator() =>
        Assert.SkipUnless(server.Operator is not null,
            $"No operators' client: set {ContractServer.OperatorClientIdVariable} and {ContractServer.OperatorClientSecretVariable} to check tenants.");

    private async Task<HttpResponseMessage> OperatorAsync(HttpMethod method, string path, object? body = null)
    {
        RequireOperator();
        return await _consumer.AdminAsync(method, path, body, await _consumer.OperatorTokenAsync(), ContractServer.SystemTenant);
    }

    private async Task<Guid> CreateAsync(string slug)
    {
        using var response = await OperatorAsync(HttpMethod.Post, "tenants",
            new { slug, displayName = "Contract tenant", administrator = new { email = Consumer.NewEmail() } });
        return (await CreatedAsync(response)).GetProperty("id").GetGuid();
    }

    // Tenants aren't deleted: one a wrong answer made anyway is suspended before the check fails.
    private async Task<JsonElement> CreatedAsync(HttpResponseMessage response)
    {
        if (response.StatusCode != HttpStatusCode.Created)
            await SuspendIfMadeAsync(response);
        return await Consumer.JsonAsync(response, HttpStatusCode.Created);
    }

    private async Task RefusedAsync(HttpResponseMessage response, HttpStatusCode expected, string code)
    {
        await SuspendIfMadeAsync(response);
        await Consumer.ProblemAsync(response, expected, code);
    }

    private async Task SuspendIfMadeAsync(HttpResponseMessage response)
    {
        if (!response.IsSuccessStatusCode)
            return;

        Guid? tenantId = null;
        try
        {
            using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Consumer.Cancellation));
            if (body.RootElement is { ValueKind: JsonValueKind.Object } root && root.TryGetProperty("id", out var id)
                && id.ValueKind == JsonValueKind.String && id.TryGetGuid(out var parsed))
                tenantId = parsed;
        }
        catch (JsonException)
        {
            // Not JSON: the check that follows says so.
        }

        if (tenantId is { } made)
            await SuspendAsync(made);
    }

    // What the suite can do instead of deleting: a suspended tenant answers nothing.
    private async Task SuspendAsync(Guid id)
    {
        using var response = await OperatorAsync(HttpMethod.Patch, $"tenants/{id}", Consumer.MergePatch("{\"status\":\"suspended\"}"));
        await Consumer.JsonAsync(response, HttpStatusCode.OK);
    }

    // A slug at most 63 characters long, made of lower-case letters, digits and dashes.
    private static string NewSlug() => $"contract-{Guid.NewGuid():N}";
}
