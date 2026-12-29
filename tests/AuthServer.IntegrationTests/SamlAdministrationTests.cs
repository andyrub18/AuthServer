using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>ADR-0034 in the console and the admin API: a SAML connection from its provider's metadata document or from typed settings.</summary>
public sealed class SamlAdministrationTests(AuthServerFactory factory)
{
    // Keys are slow to make, and nothing here signs with them.
    private static readonly X509Certificate2 First = FakeSamlProvider.NewCertificate(endsInDays: 300);
    private static readonly X509Certificate2 Second = FakeSamlProvider.NewCertificate(endsInDays: 500);
    private static readonly X509Certificate2 Ending = FakeSamlProvider.NewCertificate(endsInDays: 29);
    private static readonly X509Certificate2 Ended = FakeSamlProvider.NewCertificate(endsInDays: -1);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_administrator_connects_a_provider_with_its_metadata_document_and_replaces_its_certificate()
    {
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var provider = NewProvider();
        var domain = $"{TestData.Unique("d")}.example.test";

        var created = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Connections/Create"),
            ("Input.Kind", "Saml"), ("Input.Name", "Contoso"), ("Input.Metadata", provider.Metadata()), ("Input.SubjectAttribute", "employeeNumber"),
            ("Input.Domains", domain), ("Input.Enabled", "true"), ("YourPassword", TestData.Password));
        var edit = Oidc.PathOf(created.Headers.Location!);
        var page = WebUtility.HtmlDecode(await browser.Http.GetStringAsync(edit, Cancellation));

        var connection = Assert.Single(await ListAsync(tenant));
        Assert.Equal((ConnectionKind.Saml, provider.Issuer, provider.SignInUrl, "employeeNumber", null, true),
            (connection.Kind, connection.Issuer, connection.SignInUrl, connection.SubjectAttribute, connection.ClientId, connection.Enabled));
        Assert.Equal([Convert.ToBase64String(First.RawData)], connection.Certificates);
        Assert.Contains($"id=\"entity-id\">https://localhost{tenant.Url($"connect/upstream/{connection.Id}/metadata")}<", page);
        Assert.Contains($"id=\"acs-url\">https://localhost{tenant.Url($"connect/upstream/{connection.Id}/acs")}<", page);
        Assert.Contains(First.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256), page);
        Assert.Contains("people can't change their own address", string.Join(' ', page.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)));

        // The next certificate below the first, then a new document in place of both.
        var save = edit.Split('?')[0];
        (string, string)[] rules = [("Input.Name", "Contoso"), ("Input.Domains", domain), ("Input.Enabled", "true"), ("YourPassword", TestData.Password)];
        var added = await browser.SubmitFormAsync(
            save, [.. rules, ("Input.SignInUrl", provider.SignInUrl), ("Input.Certificates", First.ExportCertificatePem() + "\n" + Second.ExportCertificatePem())]);
        Assert.Equal($"{save}?done=saved", Oidc.PathOf(added.Headers.Location!));
        Assert.Equal(2, Assert.Single(await ListAsync(tenant)).Certificates.Count);
        await browser.SubmitFormAsync(
            save, [.. rules, ("Input.SignInUrl", "ignored"), ("Input.Certificates", "ignored"), ("Input.Metadata", provider.Metadata(certificates: Second))]);
        connection = Assert.Single(await ListAsync(tenant));
        Assert.Equal([Convert.ToBase64String(Second.RawData)], connection.Certificates);
        Assert.Equal((provider.SignInUrl, "employeeNumber"), (connection.SignInUrl, connection.SubjectAttribute));

        var updates = (await factory.AuditEventsAboutAsync(tenant, AuditSubject.Connection(connection.Id)))
            .Where(e => e.Action == AuditActions.ConnectionUpdated).Select(e => AuditService.DataOf(e)["fields"]);
        Assert.Equal(["certificates", "certificates"], updates);
    }

    [Fact]
    public async Task An_administrator_can_type_what_the_metadata_document_would_say()
    {
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var provider = NewProvider();

        var created = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Connections/Create"),
            ("Input.Kind", "Saml"), ("Input.Name", "Contoso"), ("Input.Issuer", provider.Issuer), ("Input.SignInUrl", provider.SignInUrl),
            ("Input.Certificates", First.ExportCertificatePem()), ("Input.Domains", $"{TestData.Unique("d")}.example.test"),
            ("YourPassword", TestData.Password));

        Assert.EndsWith("?done=created", Oidc.PathOf(created.Headers.Location!));
        var connection = Assert.Single(await ListAsync(tenant));
        Assert.Equal((provider.Issuer, provider.SignInUrl, null), (connection.Issuer, connection.SignInUrl, connection.SubjectAttribute));
    }

    [Fact]
    public async Task What_is_not_right_is_refused_with_the_reason_and_changes_nothing()
    {
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectSamlAsync(tenant);
        async Task<string> CreateAsync(params (string, string)[] fields) => WebUtility.HtmlDecode(await ReadAsync(await browser.SubmitFormAsync(
            tenant.Url("Auth/Admin/Connections/Create"),
            [("Input.Kind", "Saml"), ("Input.Name", "Contoso"), ("Input.Domains", $"{TestData.Unique("d")}.example.test"), ("YourPassword", TestData.Password), .. fields])));
        async Task<string> EditAsync(params (string, string)[] fields) => WebUtility.HtmlDecode(await ReadAsync(await browser.SubmitFormAsync(
            tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}"),
            // The first value of a field given twice is the one read.
            [.. fields, ("Input.Name", "Contoso"), ("Input.Domains", connection.Domain), ("YourPassword", TestData.Password)])));

        var another = NewProvider();
        Assert.Contains("The sign-in address is", await CreateAsync(("Input.Issuer", "urn:idp"), ("Input.Certificates", First.ExportCertificatePem())));
        Assert.Contains("metadata document", await CreateAsync(("Input.Metadata", "<!DOCTYPE a [<!ENTITY b \"c\">]><a>&b;</a>")));
        Assert.Contains("metadata document", await CreateAsync(("Input.Metadata", "not xml")));
        Assert.Contains("certificate", await EditAsync(("Input.SignInUrl", connection.Provider.SignInUrl)));
        Assert.Contains("The sign-in address is", await EditAsync(("Input.SignInUrl", "http://idp.example.test"), ("Input.Certificates", First.ExportCertificatePem())));
        // Another provider's document would sign in other people under the same links.
        Assert.Contains("another provider", await EditAsync(("Input.Metadata", another.Metadata())));
        // As every change to a connection.
        Assert.Contains("Type your password: changing how people sign in asks for it.",
            await EditAsync(("Input.Metadata", connection.Provider.Metadata(certificates: Second)), ("YourPassword", "")));

        var stored = Assert.Single(await ListAsync(tenant));
        Assert.Equal([Convert.ToBase64String(connection.Provider.Certificate.RawData)], stored.Certificates);
        Assert.Equal(connection.Name, stored.Name);
    }

    [Fact]
    public async Task The_console_says_when_a_provider_s_last_certificate_ends_soon_and_AuthServer_takes_it_past_that_day()
    {
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        Task<SamlConnection> ConnectAsync(params X509Certificate2[] certificates) => factory.ConnectSamlAsync(
            tenant, input => input with { Certificates = [.. certificates.Select(certificate => certificate.ExportCertificatePem())] });
        var (ending, replaced, fine) = (await ConnectAsync(Ended, Ending), await ConnectAsync(Ending, Second), await ConnectAsync(First));
        var over = await factory.ConnectSamlAsync(tenant, provider: new FakeSamlProvider($"urn:{TestData.Unique("idp")}", Ended));

        var list = await browser.Http.GetStringAsync(tenant.Url("Auth/Admin/Connections"), Cancellation);
        Task<string> PageAsync(SamlConnection connection) =>
            browser.Http.GetStringAsync(tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}"), Cancellation);

        Assert.Contains($"Its last certificate ends on {Day(Ending)}", list);
        Assert.Contains($"Its last certificate ends on {Day(Ended)}", list);
        Assert.Equal(2, list.Split("Its last certificate ends on").Length - 1);
        Assert.Contains($"certificates ends on {Day(Ending)}", await PageAsync(ending));
        Assert.DoesNotContain("certificates ends on", await PageAsync(replaced));
        Assert.DoesNotContain("certificates ends on", await PageAsync(fine));

        var user = await factory.CreateUserAsync(tenant, email: over.NewEmail());
        using var theirs = factory.CreateBrowser();
        await theirs.SignInWithSamlAsync(factory, over, SamlConnection.Person(user.Email!));
    }

    [Fact]
    public async Task The_admin_API_creates_reads_and_changes_a_saml_connection()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        var provider = NewProvider();
        var domain = $"{TestData.Unique("d")}.example.test";

        var creating = await SendAsync(browser, tenant, token, HttpMethod.Post, "connections", new
        {
            kind = "saml",
            name = "Contoso",
            metadata = provider.Metadata(),
            subjectAttribute = "employeeNumber",
            domains = new[] { domain },
        });
        var created = await AdminApi.ReadJsonAsync(creating);
        var id = created.GetProperty("id").GetGuid();

        Assert.Equal(HttpStatusCode.Created, creating.StatusCode);
        Assert.Equal(("saml", provider.Issuer, provider.SignInUrl, "employeeNumber"),
            (Text(created, "kind"), Text(created, "issuer"), Text(created, "signInUrl"), Text(created, "subjectAttribute")));
        Assert.Equal(
            ($"https://localhost{tenant.Url($"connect/upstream/{id}/metadata")}", $"https://localhost{tenant.Url($"connect/upstream/{id}/acs")}"),
            (Text(created, "entityId"), Text(created, "acsUrl")));
        // What it has none of isn't there, or is null.
        Assert.All(["clientId", "redirectUri"], name => Assert.True(!created.TryGetProperty(name, out var value) || value.ValueKind is JsonValueKind.Null, name));
        var certificate = Assert.Single(created.GetProperty("certificates").EnumerateArray());
        Assert.Equal(Thumbprint(First), Text(certificate, "thumbprint"));
        Assert.Equal(First.NotAfter.ToUniversalTime(), certificate.GetProperty("endsAt").GetDateTimeOffset().UtcDateTime);

        // An app rotates the certificate, by hand and then with a document.
        var typed = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Patch, $"connections/{id}",
            new { signInUrl = "https://saml.example.test/new", certificates = new[] { First.ExportCertificatePem(), Convert.ToBase64String(Second.RawData) } }));
        Assert.Equal("https://saml.example.test/new", Text(typed, "signInUrl"));
        Assert.Equal([Thumbprint(First), Thumbprint(Second)], Thumbprints(typed));
        var read = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Patch, $"connections/{id}", new { metadata = provider.Metadata(certificates: Second) }));
        Assert.Equal((provider.SignInUrl, "employeeNumber"), (Text(read, "signInUrl"), Text(read, "subjectAttribute")));
        Assert.Equal([Thumbprint(Second)], Thumbprints(read));
        Assert.Equal([domain], read.GetProperty("domains").EnumerateArray().Select(item => item.GetString()));
    }

    [Fact]
    public async Task The_admin_API_refuses_settings_of_another_kind_and_a_document_beside_what_it_says()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        var saml = await factory.ConnectSamlAsync(tenant);
        var oidc = await factory.ConnectAsync(tenant);
        var provider = NewProvider();
        var (pem, domains) = (First.ExportCertificatePem(), new[] { $"{TestData.Unique("d")}.example.test" });
        async Task RefusedAsync(HttpMethod method, string path, object body)
        {
            var response = await SendAsync(browser, tenant, token, method, path, body);
            Assert.Equal((HttpStatusCode.BadRequest, "validation_failed"), (response.StatusCode, await AdminApi.ProblemCodeAsync(response)));
        }

        var (issuer, signInUrl) = (provider.Issuer, provider.SignInUrl);
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "saml", name = "Contoso", domains });
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "saml", name = "Contoso", domains, issuer, signInUrl });
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "saml", name = "Contoso", domains, issuer, signInUrl, certificates = new[] { pem }, clientId = "app" });
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "saml", name = "Contoso", domains, issuer, signInUrl, certificates = new[] { pem }, clientSecret = "a secret" });
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "saml", name = "Contoso", domains, issuer, metadata = provider.Metadata() });
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "saml", name = "Contoso", domains, metadata = "<a/>" });
        await RefusedAsync(HttpMethod.Post, "connections", new { kind = "google", name = "Contoso", domains, clientId = "app", clientSecret = "a secret", certificates = new[] { pem } });
        await RefusedAsync(HttpMethod.Patch, $"connections/{saml.Id}", new { clientSecret = "a secret" });
        await RefusedAsync(HttpMethod.Patch, $"connections/{saml.Id}", new { clientId = "app" });
        await RefusedAsync(HttpMethod.Patch, $"connections/{saml.Id}", new { subjectAttribute = "mail" });
        await RefusedAsync(HttpMethod.Patch, $"connections/{saml.Id}", new { certificates = Array.Empty<string>() });
        await RefusedAsync(HttpMethod.Patch, $"connections/{saml.Id}", new { metadata = provider.Metadata() });
        await RefusedAsync(HttpMethod.Patch, $"connections/{saml.Id}", new { metadata = saml.Provider.Metadata(), signInUrl });
        await RefusedAsync(HttpMethod.Patch, $"connections/{oidc.Id}", new { certificates = new[] { pem } });
        await RefusedAsync(HttpMethod.Patch, $"connections/{oidc.Id}", new { metadata = provider.Metadata() });

        Assert.Equal(2, (await ListAsync(tenant)).Count);
        Assert.DoesNotContain(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.ConnectionUpdated), _ => true);
    }

    [Theory]
    [InlineData("client_id = 'app'")]
    [InlineData("sign_in_url = NULL")]
    [InlineData("certificates = NULL")]
    [InlineData("kind = 'oidc'")]
    public async Task The_database_keeps_each_kind_s_own_settings(string change)
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());

        var refused = await Assert.ThrowsAsync<PostgresException>(() => factory.UseAsync<AuthServerDbContext, int>(connection.Tenant, db =>
#pragma warning disable EF1002 // The test's own text.
            db.Database.ExecuteSqlRawAsync($"UPDATE auth.connections SET {change} WHERE id = '{connection.Id}'", Cancellation)));
#pragma warning restore EF1002

        Assert.Equal(PostgresErrorCodes.CheckViolation, refused.SqlState);
    }

    private static FakeSamlProvider NewProvider() => new($"urn:{TestData.Unique("idp")}", First);

    private static string Day(X509Certificate2 certificate) => certificate.NotAfter.ToUniversalTime().ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    private static string Thumbprint(X509Certificate2 certificate) =>
        certificate.GetCertHashString(System.Security.Cryptography.HashAlgorithmName.SHA256);

    private static List<string?> Thumbprints(JsonElement connection) =>
        [.. connection.GetProperty("certificates").EnumerateArray().Select(certificate => certificate.GetProperty("thumbprint").GetString())];

    private static string? Text(JsonElement element, string name) => element.GetProperty(name).GetString();

    private async Task<(TestBrowser Browser, TestTenant Tenant)> SignInAsAdministratorAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return (browser, tenant);
    }

    private async Task<(TestTenant Tenant, string Token)> TenantAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.ConnectionsManage);
        using var browser = factory.CreateBrowser();
        return (tenant, await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.ConnectionsManage));
    }

    // A JSON body: an object, or a merge patch.
    private static Task<HttpResponseMessage> SendAsync(TestBrowser browser, TestTenant tenant, string token, HttpMethod method, string path, object body) =>
        AdminApi.SendAsync(browser.Http, tenant, token, method, path, body);

    private Task<IReadOnlyList<ConnectionDetails>> ListAsync(TestTenant tenant) =>
        factory.UseAsync<ConnectionService, IReadOnlyList<ConnectionDetails>>(tenant, connections => connections.ListAsync(Cancellation));

    private static async Task<string> ReadAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync(Cancellation);
    }
}
