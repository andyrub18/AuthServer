using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>The admin API's connections to a tenant's own identity providers (ADR-0030, ADR-0034), under <c>admin.connections.manage</c>.</summary>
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

    [Fact]
    public async Task A_saml_connection_has_two_addresses_to_register_and_no_client()
    {
        await using var cleanup = _consumer.Cleanup();
        using var key = RSA.Create(2048);
        using var certificate = new CertificateRequest("CN=idp.example.test", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            .CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30));

        using var response = await AdminAsync(HttpMethod.Post, "connections", new
        {
            kind = "saml",
            name = "Contract provider",
            issuer = "urn:contract:idp",
            signInUrl = "https://idp.example.test/saml",
            certificates = new[] { certificate.ExportCertificatePem() },
            subjectAttribute = "employeeNumber",
            domains = new[] { NewDomain() },
            enabled = false,
        });
        var created = await cleanup.CreatedAsync(response, "connections");
        var id = created.GetProperty("id").GetGuid();
        using var patched = await AdminAsync(HttpMethod.Patch, $"connections/{id}", Consumer.MergePatch("{\"signInUrl\":\"https://idp.example.test/new\"}"));
        using var issuer = await AdminAsync(HttpMethod.Patch, $"connections/{id}", Consumer.MergePatch("{\"issuer\":\"urn:contract:other\"}"));
        var changed = await Consumer.JsonAsync(patched, HttpStatusCode.OK);

        Assert.Equal("saml", created.GetProperty("kind").GetString());
        Assert.Equal("urn:contract:idp", created.GetProperty("issuer").GetString());
        Assert.Equal("employeeNumber", created.GetProperty("subjectAttribute").GetString());
        Assert.EndsWith($"/connect/upstream/{id}/metadata", created.GetProperty("entityId").GetString());
        Assert.EndsWith($"/connect/upstream/{id}/acs", created.GetProperty("acsUrl").GetString());
        var stored = Assert.Single(created.GetProperty("certificates").EnumerateArray());
        Assert.Equal(certificate.GetCertHashString(HashAlgorithmName.SHA256), stored.GetProperty("thumbprint").GetString(), ignoreCase: true);
        Assert.InRange(stored.GetProperty("endsAt").GetDateTimeOffset(), DateTimeOffset.UtcNow.AddDays(29), DateTimeOffset.UtcNow.AddDays(31));
        Assert.Equal("https://idp.example.test/new", changed.GetProperty("signInUrl").GetString());
        await Consumer.ProblemAsync(issuer, HttpStatusCode.BadRequest, "validation_failed");

        // What the provider reads, at the address that names this connection there.
        using var metadata = await server.Http.GetAsync(created.GetProperty("entityId").GetString(), TestContext.Current.CancellationToken);
        Assert.Equal(HttpStatusCode.OK, metadata.StatusCode);
        Assert.Contains($"/connect/upstream/{id}/acs", await metadata.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    // Works against any server: whatever its operator allows, it isn't this.
    [Fact]
    public async Task An_ldap_connection_only_reaches_a_server_that_the_operator_allows()
    {
        using var refused = await AdminAsync(HttpMethod.Post, "connections", new
        {
            kind = "ldap",
            name = "Contract directory",
            host = "directory.example.test",
            port = 636,
            accountName = "cn=reader,dc=example,dc=test",
            accountPassword = "a password for the contract suite",
            baseDn = "dc=example,dc=test",
            directoryType = "active_directory",
            maxWrongPasswords = 5,
            domains = new[] { NewDomain() },
            enabled = false,
        });

        await Consumer.ProblemAsync(refused, HttpStatusCode.BadRequest, "validation_failed");
        var body = await refused.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        Assert.Contains("AuthServer:Connections:Directories", body);
        Assert.DoesNotContain("a password for the contract suite", body);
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
