using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0035 in the console and the admin API: a connection to a directory that the server's operator allows, and to no other. The service
/// account's password goes in and never comes out.
/// </summary>
public sealed class DirectoryAdministrationTests(AuthServerFactory factory)
{
    private const string NotAllowed = "allowed this directory for this tenant";

    private static readonly string Authority = FakeDirectory.Authority.ExportCertificatePem();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_console_offers_directories_only_to_the_tenant_that_the_operator_allows_them_for()
    {
        await using var directory = new FakeDirectory();
        var (allowed, tenant) = await SignInAsAdministratorAsync();
        var (other, stranger) = await SignInAsAdministratorAsync();
        using var _ = allowed;
        using var __ = other;
        factory.Allow(tenant, directory);

        var offered = await PageAsync(allowed, tenant.Url("Auth/Admin/Connections/Create"));
        var not = await PageAsync(other, stranger.Url("Auth/Admin/Connections/Create"));
        var forced = await ReadAsync(await other.SubmitFormAsync(stranger.Url("Auth/Admin/Connections/Create"), CreateFields(directory)));

        Assert.Contains("value=\"Ldap\"", offered);
        Assert.Contains(AddressOf(directory), offered);
        Assert.DoesNotContain("value=\"Ldap\"", not);
        Assert.DoesNotContain(AddressOf(directory), not);
        Assert.Contains("AuthServer:Connections:Directories", not);
        AssertRefused(forced);
        Assert.Empty(await ListAsync(stranger));
        Assert.Equal(0, directory.Connections);
    }

    [Fact]
    public async Task An_administrator_connects_a_directory_tests_it_and_changes_it()
    {
        await using var directory = new FakeDirectory();
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        factory.Allow(tenant, directory);
        var domain = $"{TestData.Unique("d")}.example.test";

        var creating = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Connections/Create"), CreateFields(directory, ("Input.Domains", domain)));
        var edit = Oidc.PathOf(creating.Headers.Location!);
        var page = await PageAsync(browser, edit);

        var created = Assert.Single(await ListAsync(tenant));
        Assert.Equal((ConnectionKind.Ldap, null, FakeDirectory.AccountName), (created.Kind, created.Issuer, created.ClientId));
        Assert.Equal(new LdapServer(FakeDirectory.Host, directory.Port, FakeDirectory.BaseDn, LdapDirectoryType.ActiveDirectory, 4), created.Ldap);
        Assert.Contains("Test it below", page);
        Assert.All([AddressOf(directory), FakeDirectory.BaseDn, FakeDirectory.AccountName, "Active Directory"], text => Assert.Contains(text, page));
        AssertHasNoSecret(page);

        // The settings as saved, for someone who isn't there.
        var tested = await browser.PressAsync(await RawAsync(browser, edit), "Test");
        Assert.Contains("It works:", TestResultOf(await ReadAsync(tested)));
        Assert.Equal([(FakeDirectory.AccountName, FakeDirectory.AccountPassword)], directory.Binds);
        Assert.EndsWith("@test.invalid", Assert.Single(directory.Searches).Value);

        // From that same page, without typing the password again: it's kept.
        var save = edit.Split('?')[0];
        var saved = await browser.SubmitFormAsync(save, EditFields(directory, ("Input.Name", "Fabrikam"), ("Input.Domains", domain), ("Input.MaxWrongPasswords", "7")));
        Assert.Equal($"{save}?done=saved", Oidc.PathOf(saved.Headers.Location!));
        var connection = Assert.Single(await ListAsync(tenant));
        Assert.Equal(("Fabrikam", 7), (connection.Name, connection.Ldap!.MaxWrongPasswords));
        Assert.Contains("It works:", TestResultOf(await ReadAsync(await TestAsync(browser, tenant, connection.Id))));

        // A new one, kept as typed.
        await browser.SubmitFormAsync(save, EditFields(directory, ("Input.Domains", domain), ("AccountPassword", FakeDirectory.AccountPassword.Trim())));
        Assert.Contains("refused the service account", TestResultOf(await ReadAsync(await TestAsync(browser, tenant, connection.Id))));
        Assert.Equal(FakeDirectory.AccountPassword.Trim(), directory.Binds.Last().Password);

        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.Connection(connection.Id));
        Assert.Equal("ldap", AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.ConnectionCreated))["kind"]);
        Assert.Contains(events, e => e.Action == AuditActions.ConnectionUpdated && AuditService.DataOf(e)["fields"].Contains("account_password", StringComparison.Ordinal));
        Assert.All(events, e => AssertHasNoSecret(e.Data ?? string.Empty));
    }

    [Fact]
    public async Task The_test_button_says_which_step_fails()
    {
        await using var directory = new FakeDirectory();
        var gone = new FakeDirectory();
        await gone.DisposeAsync();
        using var stranger = FakeDirectory.MakeAuthority("Another Root");
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        async Task<string> ResultAsync(FakeDirectory server, Func<ConnectionInput, ConnectionInput>? change = null)
        {
            var connection = await factory.ConnectDirectoryAsync(tenant, server, change);
            var result = TestResultOf(await ReadAsync(await TestAsync(browser, tenant, connection.Id)));
            await factory.UseAsync<ConnectionService, bool>(tenant, async connections => (await connections.DeleteAsync(connection.Id, Cancellation)).Succeeded);
            return result;
        }

        Assert.Contains("It works:", await ResultAsync(directory));
        Assert.Contains("No answer from the server", await ResultAsync(gone));
        Assert.Contains("certificate was refused", await ResultAsync(directory, input => input with { Certificates = [stranger.ExportCertificatePem()] }));
        // None given: those that this system trusts, which the directory's isn't.
        Assert.Contains("certificate was refused", await ResultAsync(directory, input => input with { Certificates = null }));
        Assert.Empty(directory.Binds.Skip(1));
        var account = await ResultAsync(directory, input => input with { Ldap = input.Ldap! with { AccountPassword = "an old password" } });
        Assert.Contains("refused the service account (result code 49)", account);
        var noBase = await ResultAsync(directory, input => input with { Ldap = input.Ldap! with { BaseDn = "ou=nowhere,dc=contoso,dc=test" } });
        Assert.Contains("refused to search the base (result code 32)", noBase);
        // Its own words aren't repeated: they can hold names.
        Assert.DoesNotContain("NameErr", noBase);

        // Taken off the operator's list since: it isn't called.
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var calls = directory.Connections;
        await using var strict = factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.PostConfigure<LdapSettings>(settings => settings.Allowed = [])));
        using var theirs = AuthServerFactory.CreateBrowser(strict);
        await theirs.SignInAsync(tenant, (await factory.CreateUserAsync(tenant, isAdministrator: true)).Email!, TestData.Password);
        Assert.Contains("no longer allows this directory", TestResultOf(await ReadAsync(await TestAsync(theirs, tenant, connection.Id))));
        Assert.Equal(calls, directory.Connections);
    }

    [Fact]
    public async Task Only_an_administrator_can_test_and_only_a_directory()
    {
        await using var directory = new FakeDirectory();
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var other = await factory.ConnectAsync(tenant);
        var user = await factory.CreateUserAsync(tenant);
        using var theirs = factory.CreateBrowser();
        await theirs.SignInAsync(tenant, user.Email!, TestData.Password);
        var url = tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}?handler=Test");

        var refused = await theirs.PostWithTokenFromAsync(tenant.Url("Auth/Account/ChangePassword"), url);
        var untokened = await browser.Http.PostAsync(url, new FormUrlEncodedContent([]), Cancellation);
        var wrongKind = await browser.PostWithTokenFromAsync(
            tenant.Url($"Auth/Admin/Connections/Edit/{other.Id}"), tenant.Url($"Auth/Admin/Connections/Edit/{other.Id}?handler=Test"));

        Assert.Equal(HttpStatusCode.Redirect, refused.StatusCode);
        Assert.Contains("AccessDenied", refused.Headers.Location!.ToString());
        Assert.Equal(HttpStatusCode.BadRequest, untokened.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, wrongKind.StatusCode);
        Assert.Equal(0, directory.Connections);
    }

    [Fact]
    public async Task What_is_not_right_is_refused_with_the_reason_and_changes_nothing()
    {
        await using var directory = new FakeDirectory();
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        // The first value of a field given twice is the one read.
        async Task<string> CreateAsync(params (string, string)[] fields) =>
            await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Connections/Create"), CreateFields(directory, fields)));
        async Task<string> EditAsync(params (string, string)[] fields) => await ReadAsync(await browser.SubmitFormAsync(
            tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}"), EditFields(directory, [.. fields, ("Input.Domains", connection.Domain)])));

        foreach (var fields in new (string, string)[][]
        {
            [("Input.Server", "elsewhere.example.test:636")], [("Input.AccountName", "")], [("AccountPassword", "")], [("Input.BaseDn", "")],
            [("Input.MaxWrongPasswords", "0")], [("Input.MaxWrongPasswords", "21")], [("Input.TrustsSecondFactor", "true")],
            [("Input.Certificates", "not a certificate")], [("Input.Issuer", "https://idp.example.test")], [("ClientSecret", "a secret")], [("YourPassword", "")],
        })
        {
            var page = await CreateAsync(fields);
            AssertRefused(page);
            AssertHasNoSecret(page);
        }

        foreach (var fields in new (string, string)[][]
        {
            [("Input.AccountName", "")], [("Input.MaxWrongPasswords", "0")], [("Input.Certificates", "not a certificate")],
            [("YourPassword", "")], [("Input.Name", "")],
        })
            AssertRefused(await EditAsync(fields));

        // The operator may have taken the server off the list since the page was shown: the password typed for it goes to no other.
        foreach (var server in new[] { "elsewhere.example.test:636", "" })
        {
            var refused = await EditAsync(("Input.Server", server), ("AccountPassword", "for elsewhere"));
            AssertRefused(refused);
            Assert.DoesNotContain("for elsewhere", refused);
        }

        var stored = Assert.Single(await ListAsync(tenant));
        Assert.Equal((connection.Name, FakeDirectory.AccountName, directory.Port), (stored.Name, stored.ClientId, stored.Ldap!.Port));
        Assert.Equal(FakeDirectory.Host, stored.Ldap.Host);
        Assert.Contains("It works:", TestResultOf(await ReadAsync(await TestAsync(browser, tenant, connection.Id))));
    }

    [Fact]
    public async Task The_admin_API_creates_reads_and_changes_a_connection_to_a_directory()
    {
        await using var directory = new FakeDirectory();
        await using var second = new FakeDirectory();
        var (tenant, token) = await TenantAsync();
        factory.Allow(tenant, directory);
        factory.Allow(tenant, second);
        using var browser = factory.CreateBrowser();
        var domain = $"{TestData.Unique("d")}.example.test";

        var creating = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, "connections", new
        {
            kind = "ldap",
            name = "Contoso",
            host = FakeDirectory.Host,
            port = directory.Port,
            accountName = FakeDirectory.AccountName,
            accountPassword = FakeDirectory.AccountPassword,
            baseDn = FakeDirectory.BaseDn,
            directoryType = "active_directory",
            certificates = new[] { Authority },
            domains = new[] { domain },
        });
        var created = await AdminApi.ReadJsonAsync(creating);
        var id = created.GetProperty("id").GetGuid();

        Assert.Equal(HttpStatusCode.Created, creating.StatusCode);
        Assert.Equal(("ldap", FakeDirectory.Host, directory.Port, FakeDirectory.AccountName),
            (Text(created, "kind"), Text(created, "host"), created.GetProperty("port").GetInt32(), Text(created, "accountName")));
        Assert.Equal((FakeDirectory.BaseDn, "active_directory", 5),
            (Text(created, "baseDn"), Text(created, "directoryType"), created.GetProperty("maxWrongPasswords").GetInt32()));
        var authority = Assert.Single(created.GetProperty("certificates").EnumerateArray());
        Assert.Equal(FakeDirectory.Authority.GetCertHashString(HashAlgorithmName.SHA256), Text(authority, "thumbprint"));
        Assert.All(["issuer", "clientId", "redirectUri", "entityId", "acsUrl", "signInUrl", "accountPassword"], name =>
            Assert.True(!created.TryGetProperty(name, out var value) || value.ValueKind is JsonValueKind.Null, name));

        // Another controller of the same domain, and the account's next password.
        var changing = await PatchAsync(new { port = second.Port, accountPassword = "the next password", maxWrongPasswords = 3 });
        var changed = await AdminApi.ReadJsonAsync(changing);
        var read = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Get, $"connections/{id}", null);
        Assert.Equal((HttpStatusCode.OK, second.Port, 3),
            (changing.StatusCode, changed.GetProperty("port").GetInt32(), changed.GetProperty("maxWrongPasswords").GetInt32()));
        foreach (var text in new[] { created.GetRawText(), changed.GetRawText(), await read.Content.ReadAsStringAsync(Cancellation) })
        {
            AssertHasNoSecret(text);
            Assert.DoesNotContain("the next password", text);
        }

        // The system's own authorities again.
        var trusted = await PatchAsync(new { certificates = Array.Empty<string>(), accountPassword = "the next password" });
        Assert.Empty((await AdminApi.ReadJsonAsync(trusted)).GetProperty("certificates").EnumerateArray());
        var updates = (await factory.AuditEventsAboutAsync(tenant, AuditSubject.Connection(id))).Where(e => e.Action == AuditActions.ConnectionUpdated).ToList();
        Assert.Equal(["account_password certificates", "server account_password max_wrong_passwords"], updates.Select(e => AuditService.DataOf(e)["fields"]).Order());

        Task<HttpResponseMessage> PatchAsync(object body) =>
            AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, $"connections/{id}", body);
    }

    // ADR-0036: whoever may change connections, without knowing that password, could otherwise have it sent to another server, or to someone in
    // between with a certificate of their own.
    [Fact]
    public async Task The_service_account_s_password_goes_somewhere_else_only_when_it_s_typed_again()
    {
        await using var directory = new FakeDirectory();
        using var rogue = FakeDirectory.MakeAuthority("Rogue Root");
        await using var second = new FakeDirectory(FakeDirectory.Issue(rogue, FakeDirectory.Host));
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        factory.Allow(tenant, second);
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var token = await TokenAsync(tenant);
        var edit = tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}");
        var other = rogue.ExportCertificatePem();
        (string, string) domains = ("Input.Domains", connection.Domain);
        Task<HttpResponseMessage> PatchAsync(object body) =>
            AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, $"connections/{connection.Id}", body);

        foreach (var body in new object[] { new { port = second.Port }, new { certificates = new[] { other } }, new { port = second.Port, accountName = "cn=other", name = "Renamed" } })
        {
            var refused = await PatchAsync(body);
            Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
            Assert.Contains("accountPassword", await refused.Content.ReadAsStringAsync(Cancellation));
        }

        foreach (var field in new[] { ("Input.Server", AddressOf(second)), ("Input.Certificates", other), ("Input.Certificates", "") })
            Assert.Contains("must be typed again", await ReadAsync(await browser.SubmitFormAsync(edit, EditFields(directory, field, domains))));

        // The stored one still goes where it did.
        var stored = Assert.Single(await ListAsync(tenant));
        Assert.Equal((connection.Name, FakeDirectory.AccountName, directory.Port), (stored.Name, stored.ClientId, stored.Ldap!.Port));
        Assert.Equal([Convert.ToBase64String(FakeDirectory.Authority.RawData)], stored.Certificates);
        Assert.Contains("It works:", TestResultOf(await ReadAsync(await TestAsync(browser, tenant, connection.Id))));
        Assert.Equal(0, second.Connections);

        // With one typed, that one goes there, and never the one stored before.
        Assert.Equal(HttpStatusCode.OK, (await PatchAsync(new { port = second.Port, certificates = new[] { other }, accountPassword = "a guess" })).StatusCode);
        await TestAsync(browser, tenant, connection.Id);
        Assert.Equal(["a guess"], second.AccountPasswords);
        var back = await browser.SubmitFormAsync(edit, EditFields(directory, ("AccountPassword", FakeDirectory.AccountPassword), domains));
        Assert.Equal(HttpStatusCode.Redirect, back.StatusCode);
        Assert.Contains("It works:", TestResultOf(await ReadAsync(await TestAsync(browser, tenant, connection.Id))));
    }

    // What an app sends can't make the server call anything: neither an address of its choice nor another tenant's directory.
    [Fact]
    public async Task The_admin_API_refuses_a_server_that_the_operator_doesn_t_allow_and_what_other_kinds_have()
    {
        await using var directory = new FakeDirectory();
        await using var theirs = new FakeDirectory();
        var (tenant, token) = await TenantAsync();
        factory.Allow(await factory.CreateTenantAsync(), theirs);
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var oidc = await factory.ConnectAsync(tenant);
        using var browser = factory.CreateBrowser();
        async Task<string> RefusedAsync(HttpMethod method, string path, object body)
        {
            var response = await AdminApi.SendAsync(browser.Http, tenant, token, method, path, body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            var text = await response.Content.ReadAsStringAsync(Cancellation);
            Assert.Contains("\"validation_failed\"", text);
            AssertHasNoSecret(text);
            return text;
        }

        object New(string? host = FakeDirectory.Host, int? port = null, string? baseDn = FakeDirectory.BaseDn, string? type = "other", string? account = FakeDirectory.AccountName,
            string? password = FakeDirectory.AccountPassword, bool trustsSecondFactor = false, string? clientSecret = null, string kind = "ldap") => new
            {
                kind,
                name = "Contoso",
                domains = new[] { $"{TestData.Unique("d")}.example.test" },
                host,
                port = port ?? directory.Port,
                accountName = account,
                accountPassword = password,
                baseDn,
                directoryType = type,
                trustsSecondFactor,
                clientSecret,
            };

        foreach (var elsewhere in new[] { New(host: "127.0.0.1"), New(host: "169.254.169.254", port: 80), New(port: theirs.Port), New(port: 5432) })
            Assert.Contains(NotAllowed, await RefusedAsync(HttpMethod.Post, "connections", elsewhere));
        foreach (var wrong in new[]
        {
            New(host: null), New(baseDn: null), New(type: null), New(account: null), New(password: null), New(password: ""), New(trustsSecondFactor: true),
            New(clientSecret: "a secret"), New(kind: "google"),
        })
            await RefusedAsync(HttpMethod.Post, "connections", wrong);
        Assert.Contains(NotAllowed, await RefusedAsync(HttpMethod.Patch, $"connections/{connection.Id}", new { host = "169.254.169.254" }));
        Assert.Contains(NotAllowed, await RefusedAsync(HttpMethod.Patch, $"connections/{connection.Id}", new { port = theirs.Port }));
        await RefusedAsync(HttpMethod.Patch, $"connections/{connection.Id}", new { trustsSecondFactor = true });
        await RefusedAsync(HttpMethod.Patch, $"connections/{connection.Id}", new { clientId = "app" });
        await RefusedAsync(HttpMethod.Patch, $"connections/{connection.Id}", new { baseDn = "dc=elsewhere" });
        await RefusedAsync(HttpMethod.Patch, $"connections/{connection.Id}", new { directoryType = "other" });
        await RefusedAsync(HttpMethod.Patch, $"connections/{oidc.Id}", new { accountPassword = "a password" });

        Assert.Equal(2, (await ListAsync(tenant)).Count);
        Assert.Equal((0, 0), (directory.Connections, theirs.Connections));
    }

    [Fact]
    public async Task Deleting_a_connection_deletes_its_counts()
    {
        await using var directory = new FakeDirectory();
        var (browser, tenant) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var person = connection.NewPerson();
        using var guessing = factory.CreateBrowser();
        await guessing.TypeDirectoryPasswordAsync(connection, person.Mail[0], "wrong");
        Assert.Equal(1, await factory.AttemptsAsync(connection, person));

        await browser.SubmitFormAsync(tenant.Url($"Auth/Admin/Connections/Delete/{connection.Id}"), ("YourPassword", TestData.Password));

        Assert.Empty(await ListAsync(tenant));
        Assert.Equal(0, await factory.AttemptsAsync(connection, person));
    }

    [Theory]
    [InlineData("host = NULL")]
    [InlineData("port = NULL")]
    [InlineData("base_dn = NULL")]
    [InlineData("directory_type = NULL")]
    [InlineData("max_wrong_passwords = NULL")]
    [InlineData("client_id = NULL")]
    [InlineData("protected_secret = NULL")]
    [InlineData("issuer = 'https://idp.example.test'")]
    [InlineData("sign_in_url = 'https://idp.example.test'")]
    [InlineData("kind = 'Oidc'")]
    public async Task The_database_keeps_a_directory_s_own_settings(string change)
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);

        var refused = await Assert.ThrowsAsync<PostgresException>(() => factory.UseAsync<AuthServerDbContext, int>(connection.Tenant, db =>
#pragma warning disable EF1002 // The test's own text.
            db.Database.ExecuteSqlRawAsync($"UPDATE auth.connections SET {change} WHERE id = '{connection.Id}'", Cancellation)));
#pragma warning restore EF1002

        Assert.Equal((PostgresErrorCodes.CheckViolation, "ck_connections_kind_settings"), (refused.SqlState, refused.ConstraintName));
    }

    private static (string, string)[] CreateFields(FakeDirectory directory, params (string, string)[] first) =>
    [
        .. first, ("Input.Kind", "Ldap"), ("Input.Name", "Contoso"), ("Input.Server", AddressOf(directory)), ("Input.DirectoryType", "ActiveDirectory"),
        ("Input.AccountName", FakeDirectory.AccountName), ("AccountPassword", FakeDirectory.AccountPassword), ("Input.BaseDn", FakeDirectory.BaseDn),
        ("Input.MaxWrongPasswords", "4"), ("Input.Certificates", Authority), ("Input.Domains", $"{TestData.Unique("d")}.example.test"),
        ("Input.Enabled", "true"), ("YourPassword", TestData.Password),
    ];

    private static (string, string)[] EditFields(FakeDirectory directory, params (string, string)[] first) =>
    [
        .. first, ("Input.Name", "Contoso"), ("Input.Server", AddressOf(directory)), ("Input.AccountName", FakeDirectory.AccountName),
        ("Input.MaxWrongPasswords", "4"), ("Input.Certificates", Authority), ("Input.Enabled", "true"), ("YourPassword", TestData.Password),
    ];

    private static string AddressOf(FakeDirectory directory) => string.Create(CultureInfo.InvariantCulture, $"{FakeDirectory.Host}:{directory.Port}");

    private static void AssertHasNoSecret(string text) => Assert.DoesNotContain(FakeDirectory.AccountPassword.Trim(), text);

    // Above the form, or beside one of its fields.
    private static void AssertRefused(string page) => Assert.Matches("validation-summary-errors|field-validation-error", page);

    private static string TestResultOf(string page)
    {
        const string start = "id=\"test-result\">";
        Assert.Contains(start, page);
        return page.Split(start)[1].Split("</p>")[0];
    }

    private static string? Text(JsonElement element, string name) => element.GetProperty(name).GetString();

    private static Task<HttpResponseMessage> TestAsync(TestBrowser browser, TestTenant tenant, Guid id)
    {
        var page = tenant.Url($"Auth/Admin/Connections/Edit/{id}");
        return browser.PostWithTokenFromAsync(page, page + "?handler=Test");
    }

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
        return (tenant, await TokenAsync(tenant));
    }

    private async Task<string> TokenAsync(TestTenant tenant)
    {
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.ConnectionsManage);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.ConnectionsManage);
    }

    private Task<IReadOnlyList<ConnectionDetails>> ListAsync(TestTenant tenant) =>
        factory.UseAsync<ConnectionService, IReadOnlyList<ConnectionDetails>>(tenant, connections => connections.ListAsync(Cancellation));

    private static Task<string> RawAsync(TestBrowser browser, string url) => browser.Http.GetStringAsync(url, Cancellation);

    private static async Task<string> PageAsync(TestBrowser browser, string url) => WebUtility.HtmlDecode(await RawAsync(browser, url));

    private static async Task<string> ReadAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Cancellation));
    }
}
