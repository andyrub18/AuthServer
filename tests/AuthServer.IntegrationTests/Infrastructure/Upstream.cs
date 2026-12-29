using System.Net;
using AuthServer.Core;
using AuthServer.Core.Connections;
using AuthServer.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>A tenant's connection to a <see cref="FakeProvider"/> (ADR-0030), with one email domain that no other test uses.</summary>
public sealed record TestConnection(TestTenant Tenant, Guid Id, FakeProvider Provider, string Name, string Domain)
{
    /// <summary>The provider's answer about someone with <paramref name="email"/>, as a provider of the connection's kind writes it.</summary>
    /// <param name="subject">The provider's id for them; a new one by default.</param>
    public required Func<string, string?, ProviderAnswer> Person { get; init; }

    public string Callback => Tenant.Url($"connect/upstream/{Id}/callback");

    public string NewEmail(string prefix = "user") => $"{TestData.Unique(prefix)}@{Domain}";
}

/// <summary>Sign-in through a tenant's own identity provider, for tests.</summary>
public static class Upstream
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>What the sign-in page says when a provider's answer signed no one in, whoever it was.</summary>
    public const string Refused = "provider_refused";

    /// <summary>A connection of <paramref name="tenant"/>, made as the console and the admin API do.</summary>
    /// <param name="change">Changes what is asked for: its rules, or its domains.</param>
    public static async Task<TestConnection> ConnectAsync(
        this AuthServerFactory factory, TestTenant tenant, ConnectionKind kind = ConnectionKind.Oidc, Func<ConnectionInput, ConnectionInput>? change = null)
    {
        var domain = $"{TestData.Unique("d")}.example.test";
        var directory = Guid.NewGuid();
        var issuer = kind switch
        {
            ConnectionKind.Entra => $"https://login.microsoftonline.com/{directory}/v2.0",
            ConnectionKind.Google => ConnectionService.GoogleIssuer,
            _ => $"https://{TestData.Unique("idp")}.example.test",
        };
        var input = new ConnectionInput(
            kind, TestData.Unique("Contoso"), TestData.Unique("client"), FakeProvider.ClientSecret, [domain],
            DirectoryId: kind == ConnectionKind.Entra ? directory.ToString() : null,
            Issuer: kind == ConnectionKind.Oidc ? issuer : null);
        var connection = await factory.CreateConnectionAsync(tenant, change?.Invoke(input) ?? input);
        return new TestConnection(tenant, connection.Id, factory.Providers.At(issuer), connection.Name, domain)
        {
            Person = (email, subject) => new ProviderAnswer(kind switch
            {
                // Entra's "sub" is each app's own.
                ConnectionKind.Entra => new() { ["oid"] = subject ?? TestData.Unique("oid"), ["sub"] = TestData.Unique("sub"), ["email"] = email },
                ConnectionKind.Google => new() { ["sub"] = subject ?? TestData.Unique("sub"), ["email"] = email, ["email_verified"] = true, ["hd"] = domain },
                _ => new() { ["sub"] = subject ?? TestData.Unique("sub"), ["email"] = email, ["email_verified"] = true },
            }),
        };
    }

    public static async Task<ConnectionDetails> CreateConnectionAsync(this AuthServerFactory factory, TestTenant tenant, ConnectionInput input)
    {
        var result = await factory.UseAsync<ConnectionService, AdminResult<ConnectionDetails>>(tenant, connections => connections.CreateAsync(input, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return result.Value!;
    }

    public static async Task ChangeConnectionAsync(this AuthServerFactory factory, TestConnection connection, ConnectionChanges changes)
    {
        var result = await factory.UseAsync<ConnectionService, AdminResult<ConnectionDetails>>(
            connection.Tenant, connections => connections.UpdateAsync(connection.Id, changes, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    /// <summary>The sign-in page's first form: the address, which may lead to a provider.</summary>
    public static Task<HttpResponseMessage> TypeAddressAsync(this TestBrowser browser, TestTenant tenant, string address, string? page = null)
    {
        var url = page ?? tenant.Url("Auth/Account/Login");
        return browser.PostWithTokenFromAsync(url, WithHandler(url, "Continue"), ("Address", address));
    }

    /// <summary>Presses the connection's button on the sign-in page, and gives the provider's address that the browser goes to.</summary>
    /// <param name="page">The sign-in page, where an app's request led; by default without one.</param>
    public static async Task<Uri> GoToProviderAsync(this TestBrowser browser, TestConnection connection, string? page = null)
    {
        var url = page ?? connection.Tenant.Url("Auth/Account/Login");
        var response = await browser.PostWithTokenFromAsync(url, WithHandler(url, "Continue"), ("Connection", connection.Id.ToString()));
        return ProviderIn(response, connection);
    }

    public static Uri ProviderIn(HttpResponseMessage response, TestConnection connection)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith($"{connection.Provider.Issuer}/authorize?", response.Headers.Location!.AbsoluteUri);
        return response.Headers.Location;
    }

    /// <summary>The whole way: the button, the provider, and back. Gives the server's answer, a redirect either way.</summary>
    public static async Task<HttpResponseMessage> UseProviderAsync(this TestBrowser browser, TestConnection connection, ProviderAnswer answer, string? page = null)
    {
        var response = await browser.GetAsync(connection.Provider.SignIn(await browser.GoToProviderAsync(connection, page), answer));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return response;
    }

    /// <summary>As <see cref="UseProviderAsync"/>, for someone who gets a session.</summary>
    public static async Task SignInWithProviderAsync(this TestBrowser browser, TestConnection connection, ProviderAnswer answer)
    {
        var response = await browser.UseProviderAsync(connection, answer);
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
    }

    /// <summary>Checks that the browser came back to the sign-in page with <paramref name="problem"/>, without a session.</summary>
    public static Task AssertNotSignedInAsync(this TestBrowser browser, TestConnection connection, HttpResponseMessage response, string problem) =>
        browser.AssertNotSignedInAsync(connection.Tenant, response, problem);

    public static async Task AssertNotSignedInAsync(this TestBrowser browser, TestTenant tenant, HttpResponseMessage response, string problem)
    {
        var location = new Uri("https://localhost" + Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(tenant.Url("Auth/Account/Login"), location.AbsolutePath);
        Assert.Equal(problem, Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(location.Query)["problem"]);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(tenant.Url("Auth"))).StatusCode);
    }

    public static Task<List<ExternalLogin>> ExternalLoginsOfAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<AuthServerDbContext, List<ExternalLogin>>(tenant, db =>
            db.ExternalLogins.AsNoTracking().Where(login => login.UserId == userId).ToListAsync(Cancellation));

    public static Task<Core.Users.User?> UserWithEmailAsync(this AuthServerFactory factory, TestTenant tenant, string email) =>
        factory.UseAsync<UserManager<Core.Users.User>, Core.Users.User?>(tenant, users => users.FindByEmailAsync(email));

    private static string WithHandler(string url, string handler) =>
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(url, "handler", handler);
}
