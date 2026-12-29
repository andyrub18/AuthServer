using System.Net;
using System.Security.Cryptography.X509Certificates;
using AuthServer.Core.Connections;
using AuthServer.Testing;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>A tenant's connection to a <see cref="FakeSamlProvider"/> (ADR-0034), with one email domain that no other test uses.</summary>
public sealed record SamlConnection(TestTenant Tenant, Guid Id, FakeSamlProvider Provider, string Name, string Domain)
{
    /// <summary>The connection's own path: its metadata, its answers and its callback are under it.</summary>
    public string Path(string end) => Tenant.Url($"connect/upstream/{Id}/{end}");

    public string NewEmail(string prefix = "user") => $"{TestData.Unique(prefix)}@{Domain}";

    /// <summary>The provider's right answer about someone with <paramref name="email"/>.</summary>
    /// <param name="nameId">The provider's id for them; a new one by default.</param>
    public static SamlAnswer Person(string email, string? nameId = null) => new(nameId ?? TestData.Unique("name"), ("email", email));
}

/// <summary>Sign-in through a tenant's SAML provider, for tests.</summary>
public static class Saml
{
    /// <summary>The cookie of a browser that waits for an answer, then the one of the answer that was checked.</summary>
    public const string JourneyCookie = ".AuthServer.SamlJourney.";

    public const string AnswerCookie = ".AuthServer.SamlAnswer.";

    // A key is slow to make. A test about a provider's key gives it another.
    private static readonly X509Certificate2 Key = FakeSamlProvider.NewCertificate();

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>A connection of <paramref name="tenant"/> to a provider of its own.</summary>
    /// <param name="change">Changes what is asked for: its rules, its domains or its subject attribute.</param>
    /// <param name="provider">A provider that another connection has too.</param>
    public static async Task<SamlConnection> ConnectSamlAsync(
        this AuthServerFactory factory, TestTenant tenant, Func<ConnectionInput, ConnectionInput>? change = null, FakeSamlProvider? provider = null)
    {
        provider ??= new FakeSamlProvider($"urn:{TestData.Unique("idp")}", Key);
        var domain = $"{TestData.Unique("d")}.example.test";
        var input = new ConnectionInput(
            ConnectionKind.Saml, TestData.Unique("Contoso"), ClientId: null, ClientSecret: null, [domain], Issuer: provider.Issuer,
            SignInUrl: provider.SignInUrl, Certificates: [provider.Pem]);
        var connection = await factory.CreateConnectionAsync(tenant, change?.Invoke(input) ?? input);
        return new SamlConnection(tenant, connection.Id, provider, connection.Name, domain);
    }

    public static async Task ChangeConnectionAsync(this AuthServerFactory factory, SamlConnection connection, ConnectionChanges changes)
    {
        var result = await factory.UseAsync<ConnectionService, Core.AdminResult<ConnectionDetails>>(
            connection.Tenant, connections => connections.UpdateAsync(connection.Id, changes, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    /// <summary>Presses the connection's button on the sign-in page, and gives what the provider reads in the address the browser goes to.</summary>
    /// <param name="page">The sign-in page, where an app's request led; by default without one.</param>
    public static async Task<SamlAsk> GoToSamlAsync(this TestBrowser browser, SamlConnection connection, string? page = null)
    {
        var url = page ?? connection.Tenant.Url("Auth/Account/Login");
        var handler = Microsoft.AspNetCore.WebUtilities.QueryHelpers.AddQueryString(url, "handler", "Continue");
        return AskIn(await browser.PostWithTokenFromAsync(url, handler, ("Connection", connection.Id.ToString())), connection);
    }

    public static SamlAsk AskIn(HttpResponseMessage response, SamlConnection connection)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(connection.Provider.SignInUrl + "&SAMLRequest=", response.Headers.Location!.AbsoluteUri);
        return FakeSamlProvider.Read(response.Headers.Location);
    }

    /// <summary>Posts the provider's answer as a browser does from the provider's page: see <see cref="PostFromAnotherSiteAsync"/>.</summary>
    public static Task<HttpResponseMessage> AnswerAsync(
        this TestBrowser browser, WebApplicationFactory<Program> server, SamlConnection connection, SamlAsk ask, SamlAnswer answer) =>
        browser.PostFromAnotherSiteAsync(server, connection.Path("acs"), ("SAMLResponse", connection.Provider.Answer(ask, answer)), ("RelayState", ask.RelayState));

    /// <summary>
    /// A form that another site's page posts: the browser sends the cookies that are <c>SameSite=None</c> alone, and not the session's.
    /// .NET's cookies don't know that attribute, so the names say which (<c>SamlFlowTests</c> checks the attributes themselves).
    /// </summary>
    public static async Task<HttpResponseMessage> PostFromAnotherSiteAsync(
        this TestBrowser browser, WebApplicationFactory<Program> server, string url, params (string Name, string Value)[] fields)
    {
        using var content = new FormUrlEncodedContent(fields.Select(field => KeyValuePair.Create(field.Name, field.Value)));
        return await browser.PostFromAnotherSiteAsync(server, url, content);
    }

    public static async Task<HttpResponseMessage> PostFromAnotherSiteAsync(
        this TestBrowser browser, WebApplicationFactory<Program> server, string url, HttpContent content)
    {
        using var sending = AuthServerFactory.CreateBrowser(
            server, browser.Http.DefaultRequestHeaders.TryGetValues(AuthServerFactory.TestAddressHeader, out var address) ? address.Single() : null);
        var sent = browser.Cookies.GetAllCookies().Where(cookie => cookie.Name.StartsWith(JourneyCookie, StringComparison.Ordinal)).ToList();
        sent.ForEach(cookie => sending.Cookies.Add(Copy(cookie)));

        var response = await sending.Http.PostAsync(url, content, Cancellation);

        // What the answer set or deleted counts in the browser, whoever posted.
        var kept = sending.Cookies.GetAllCookies();
        sent.Where(cookie => !kept.Any(other => other.Name == cookie.Name)).ToList().ForEach(cookie => cookie.Expired = true);
        kept.Where(cookie => !sent.Exists(other => other.Name == cookie.Name)).ToList().ForEach(cookie => browser.Cookies.Add(Copy(cookie)));
        return response;
    }

    /// <summary>The whole way: the button, the provider, its post, and our own redirect. Gives the server's last answer, a redirect either way.</summary>
    public static async Task<HttpResponseMessage> UseSamlAsync(
        this TestBrowser browser, WebApplicationFactory<Program> server, SamlConnection connection, SamlAnswer answer, string? page = null) =>
        await browser.FinishAsync(connection, await browser.AnswerAsync(server, connection, await browser.GoToSamlAsync(connection, page), answer));

    /// <summary>Follows the redirect to our own callback, when the answer was right.</summary>
    public static async Task<HttpResponseMessage> FinishAsync(this TestBrowser browser, SamlConnection connection, HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var next = Oidc.PathOf(response.Headers.Location!);
        return next.StartsWith(connection.Path("callback") + "?", StringComparison.Ordinal) ? await browser.GetAsync(next) : response;
    }

    /// <summary>As <see cref="UseSamlAsync"/>, for someone who gets a session.</summary>
    public static async Task SignInWithSamlAsync(this TestBrowser browser, WebApplicationFactory<Program> server, SamlConnection connection, SamlAnswer answer)
    {
        var response = await browser.UseSamlAsync(server, connection, answer);
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
    }

    private static Cookie Copy(Cookie cookie) => new(cookie.Name, cookie.Value, cookie.Path, cookie.Domain) { Secure = cookie.Secure, HttpOnly = cookie.HttpOnly, Expires = cookie.Expires };
}
