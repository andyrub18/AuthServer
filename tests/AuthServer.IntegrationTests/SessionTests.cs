using System.Net;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.IntegrationTests;

public sealed class SessionTests(AuthServerFactory factory)
{
    [Fact]
    public async Task A_signed_in_user_gets_a_code_without_signing_in_again()
    {
        var (browser, client) = await SignInThroughClientAsync();
        using var _ = browser;

        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));

        Oidc.CodeFrom(response, client);
    }

    [Fact]
    public async Task Signing_out_on_the_account_page_ends_the_session_for_clients()
    {
        var (browser, client) = await SignInThroughClientAsync();
        using var _ = browser;

        var signOut = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));
        Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);

        await AssertSignedOutAsync(browser, client);
    }

    [Fact]
    public async Task The_end_session_endpoint_ends_the_session_and_returns_to_the_client()
    {
        var (browser, client) = await SignInThroughClientAsync();
        using var _ = browser;

        var url = QueryHelpers.AddQueryString(client.Tenant.Url("connect/logout"), new Dictionary<string, string?>
        {
            ["client_id"] = client.ClientId,
            ["post_logout_redirect_uri"] = client.PostLogoutRedirectUri,
        });
        var response = await browser.GetAsync(url);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith(client.PostLogoutRedirectUri, response.Headers.Location!.ToString());
        await AssertSignedOutAsync(browser, client);
    }

    private async Task<(TestBrowser Browser, TestClient Client)> SignInThroughClientAsync()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var browser = factory.CreateBrowser();

        await Oidc.SignInAndGetCodeAsync(browser, client, "openid", Pkce.Create(), user.Email!, TestData.Password);
        return (browser, client);
    }

    /// <summary>With prompt=none, the server must not issue a code once the session is gone.</summary>
    private static async Task AssertSignedOutAsync(TestBrowser browser, TestClient client)
    {
        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));

        var parameters = Oidc.RedirectParameters(response, client);
        Assert.Equal("login_required", parameters["error"]);
        Assert.False(parameters.ContainsKey("code"));
    }
}
