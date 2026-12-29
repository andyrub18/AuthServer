using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>ADR-0035 against a real OpenLDAP: the client's own reading of LDAP and TLS, not the tests'.</summary>
public sealed class RealDirectoryTests(AuthServerFactory factory, OpenLdap directory) : IClassFixture<OpenLdap>
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Someone_signs_in_with_their_directory_s_password_and_is_linked_by_its_lasting_id()
    {
        var connection = await ConnectAsync(input => input with { CreateUsers = true });
        using var browser = factory.CreateBrowser();

        var refused = await browser.TypeDirectoryPasswordAsync(connection, OpenLdap.Ada, OpenLdap.AdaPassword.ToUpperInvariant());
        await browser.AssertDirectoryRefusedAsync(connection, refused);
        Assert.Equal("wrong_password", await LastErrorAsync(connection));
        var signedIn = await browser.TypeDirectoryPasswordAsync(connection, OpenLdap.Ada, OpenLdap.AdaPassword);

        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(signedIn.Headers.Location!));
        // Of their three addresses, the one they typed.
        var user = (await factory.UserWithEmailAsync(connection.Tenant, OpenLdap.Ada))!;
        Assert.Equal(("Ada", "Lovelace", true), (user.FirstName, user.LastName, user.EmailConfirmed));
        Assert.Equal(OpenLdap.AdaId.ToString(), Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).Subject);
    }

    // An address is a value for the directory, never a part of a filter.
    [Theory]
    [InlineData("*@" + OpenLdap.Domain)]
    [InlineData("a*@" + OpenLdap.Domain)]
    [InlineData("ada)(mail=*@" + OpenLdap.Domain)]
    [InlineData("*)(objectClass=*@" + OpenLdap.Domain)]
    [InlineData("\\2a@" + OpenLdap.Domain)]
    [InlineData("nobody@" + OpenLdap.Domain)]
    [InlineData(OpenLdap.Shared)]
    public async Task Only_the_address_of_one_person_finds_someone(string address)
    {
        var connection = await ConnectAsync(input => input with { CreateUsers = true });
        using var browser = factory.CreateBrowser();

        await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, address, OpenLdap.AdaPassword));

        Assert.Equal("not_found", await LastErrorAsync(connection));
    }

    // It takes one for a visitor without a name, and says "success".
    [Fact]
    public async Task An_empty_password_signs_no_one_in()
    {
        var connection = await ConnectAsync(input => input with { CreateUsers = true });
        using var browser = factory.CreateBrowser();

        var response = await browser.TypeDirectoryPasswordAsync(connection, OpenLdap.Ada, string.Empty);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
        Assert.Null(await factory.UserWithEmailAsync(connection.Tenant, OpenLdap.Ada));
    }

    [Fact]
    public async Task The_test_button_says_which_step_fails()
    {
        var tenant = await factory.CreateTenantAsync();
        using var stranger = FakeDirectory.MakeAuthority("Another Root");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, (await factory.CreateUserAsync(tenant, isAdministrator: true)).Email!, TestData.Password);

        foreach (var (expected, change) in new (string, Func<ConnectionInput, ConnectionInput>)[]
        {
            ("It works:", input => input),
            ("certificate was refused", input => input with { Certificates = [stranger.ExportCertificatePem()] }),
            ("refused the service account (result code 49)", input => input with { Ldap = input.Ldap! with { AccountPassword = "an old password" } }),
            ("refused to search the base (result code 32)", input => input with { Ldap = input.Ldap! with { BaseDn = "ou=nowhere,dc=contoso,dc=test" } }),
        })
        {
            var connection = await ConnectAsync(change, tenant);
            var page = tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}");

            var tested = await browser.PostWithTokenFromAsync(page, page + "?handler=Test");

            Assert.Contains(expected, WebUtility.HtmlDecode(await tested.Content.ReadAsStringAsync(Cancellation)));
            await factory.UseAsync<ConnectionService, bool>(tenant, async connections => (await connections.DeleteAsync(connection.Id, Cancellation)).Succeeded);
        }
    }

    private async Task<LdapTestConnection> ConnectAsync(Func<ConnectionInput, ConnectionInput> change, TestTenant? tenant = null)
    {
        tenant ??= await factory.CreateTenantAsync();
        factory.Directories.Enqueue(new AllowedDirectory(tenant.Slug, FakeDirectory.Host, directory.Port));
        var connection = await factory.CreateConnectionAsync(tenant, change(new ConnectionInput(
            ConnectionKind.Ldap, "Contoso", null, null, [OpenLdap.Domain],
            Certificates: [FakeDirectory.Authority.ExportCertificatePem()],
            Ldap: new LdapInput(
                FakeDirectory.Host, OpenLdap.AccountName, OpenLdap.AccountPassword, OpenLdap.BaseDn, LdapDirectoryType.Other, directory.Port))));
        // No fake here: what looks into one isn't used.
        return new LdapTestConnection(tenant, connection.Id, null!, connection.Name, OpenLdap.Domain);
    }

    private async Task<string> LastErrorAsync(LdapTestConnection connection) =>
        AuditService.DataOf((await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed)).MaxBy(e => e.OccurredAt)!)["error"];
}
