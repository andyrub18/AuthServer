using System.Net;
using AuthServer.Core.Connections;
using AuthServer.EntityFrameworkCore;
using AuthServer.Testing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>A tenant's connection to a <see cref="FakeDirectory"/> (ADR-0035), with one email domain that no other test uses.</summary>
public sealed record LdapTestConnection(TestTenant Tenant, Guid Id, FakeDirectory Directory, string Name, string Domain)
{
    public string NewEmail(string prefix = "user") => $"{TestData.Unique(prefix)}@{Domain}";

    /// <summary>Someone in the directory, with an address of the connection.</summary>
    public DirectoryPerson NewPerson() => Directory.Add(NewEmail());
}

/// <summary>Sign-in with a directory's password, for tests.</summary>
public static class Ldap
{
    /// <summary>The one answer for everything that the directory refused, or wasn't asked.</summary>
    public const string Refused =
        "Invalid email or password. If your password has expired, change it where you usually do. After several failed attempts, wait 30 minutes before trying again.";

    public const string Unreachable = "Your sign-in provider can't be reached right now.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>A connection of <paramref name="tenant"/>, whose operator allows the directory. The test disposes of the directory.</summary>
    public static async Task<LdapTestConnection> ConnectDirectoryAsync(
        this AuthServerFactory factory, TestTenant tenant, FakeDirectory directory, Func<ConnectionInput, ConnectionInput>? change = null)
    {
        factory.Allow(tenant, directory);
        var domain = $"{TestData.Unique("d")}.example.test";
        var input = InputFor(directory, domain);
        var connection = await factory.CreateConnectionAsync(tenant, change?.Invoke(input) ?? input);
        return new LdapTestConnection(tenant, connection.Id, directory, connection.Name, domain);
    }

    /// <summary>As the operator does, in the server's settings.</summary>
    public static void Allow(this AuthServerFactory factory, TestTenant tenant, FakeDirectory directory) =>
        factory.Directories.Enqueue(new AllowedDirectory(tenant.Slug, FakeDirectory.Host, directory.Port));

    public static ConnectionInput InputFor(FakeDirectory directory, string domain) => new(
        ConnectionKind.Ldap, TestData.Unique("Contoso"), null, null, [domain],
        Certificates: [FakeDirectory.Authority.ExportCertificatePem()],
        Ldap: new LdapInput(
            FakeDirectory.Host, FakeDirectory.AccountName, FakeDirectory.AccountPassword, FakeDirectory.BaseDn, LdapDirectoryType.ActiveDirectory,
            directory.Port));

    public static async Task ChangeConnectionAsync(this AuthServerFactory factory, LdapTestConnection connection, ConnectionChanges changes)
    {
        var result = await factory.UseAsync<ConnectionService, Core.AdminResult<ConnectionDetails>>(
            connection.Tenant, connections => connections.UpdateAsync(connection.Id, changes, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    /// <summary>The sign-in page's form for the directory's password.</summary>
    /// <param name="page">The sign-in page, where an app's request led; by default without one.</param>
    public static Task<HttpResponseMessage> TypeDirectoryPasswordAsync(
        this TestBrowser browser, LdapTestConnection connection, string address, string password, string? page = null)
    {
        var url = page ?? connection.Tenant.Url("Auth/Account/Login");
        return browser.PostWithTokenFromAsync(
            url, QueryHelpers.AddQueryString(url, "handler", "Directory"),
            ("Connection", connection.Id.ToString()), ("Address", address), ("DirectoryPassword", password));
    }

    /// <summary>As <see cref="TypeDirectoryPasswordAsync"/>, for someone who gets a session.</summary>
    public static async Task SignInWithDirectoryAsync(this TestBrowser browser, LdapTestConnection connection, DirectoryPerson person)
    {
        var response = await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
    }

    /// <summary>Checks that the page came back with <paramref name="message"/>, without a session.</summary>
    public static async Task AssertDirectoryRefusedAsync(
        this TestBrowser browser, LdapTestConnection connection, HttpResponseMessage response, string message = Refused)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(message, WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Cancellation)));
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
    }

    /// <summary>How many passwords count against the person now.</summary>
    public static Task<int> AttemptsAsync(this AuthServerFactory factory, LdapTestConnection connection, DirectoryPerson person) =>
        factory.AttemptsAsync(connection, person.Id.ToString());

    /// <summary>As the other, for the connection's service account (<see cref="DirectoryAttempt.ServiceAccount"/>) or a person by their id.</summary>
    public static Task<int> AttemptsAsync(this AuthServerFactory factory, LdapTestConnection connection, string subject) =>
        factory.UseAsync<AuthServerDbContext, int>(connection.Tenant, db => db.DirectoryAttempts
            .Where(attempt => attempt.ConnectionId == connection.Id && attempt.Subject == subject)
            .Select(attempt => attempt.Count).SingleOrDefaultAsync(Cancellation));
}
