using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.IntegrationTests;

public sealed class AuthorizationCodeFlowTests(AuthServerFactory factory)
{
    [Fact]
    public async Task Code_flow_issues_tokens_any_app_can_validate()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();

        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"openid email profile offline_access {api}", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        // A plain signed JWT for the API, checked with nothing but the published discovery document.
        var accessToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.AccessToken, audience: api);
        Assert.False(accessToken.IsEncrypted);
        Assert.Equal(user.Id.ToString(), accessToken.Subject);
        Assert.Contains(api, ScopesOf(accessToken));
        Assert.Equal(user.Email, accessToken.GetClaim("email").Value);
        Assert.DoesNotContain(accessToken.Claims, claim => claim.Type.Contains("security_stamp"));

        Assert.NotNull(tokens.IdentityToken);
        var identityToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.IdentityToken, audience: client.ClientId);
        Assert.Equal(user.Id.ToString(), identityToken.Subject);
        Assert.Equal(Oidc.Nonce, identityToken.GetClaim("nonce").Value);
        Assert.Equal("Ada Lovelace", identityToken.GetClaim("name").Value);
        Assert.True(identityToken.TryGetPayloadValue<long>("auth_time", out _));

        Assert.NotNull(tokens.RefreshToken);
    }

    [Fact]
    public async Task Refresh_keeps_the_granted_scopes_and_audience()
    {
        var (browser, client, api, tokens) = await SignInAsync("openid offline_access");
        using var _ = browser;

        var refreshed = await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!);

        var accessToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, refreshed.AccessToken, audience: api);
        Assert.Contains(api, ScopesOf(accessToken));
        Assert.NotNull(refreshed.RefreshToken);
    }

    [Fact]
    public async Task Userinfo_returns_only_the_claims_of_the_granted_scopes()
    {
        var (browser, _, _, tokens) = await SignInAsync("openid email");
        using var __ = browser;

        using var request = new HttpRequestMessage(HttpMethod.Get, factory.Tenant.Url("connect/userinfo"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        var response = await browser.Http.SendAsync(request, TestContext.Current.CancellationToken);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var claims = JsonDocument.Parse(await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        Assert.True(claims.RootElement.TryGetProperty("email", out _));
        Assert.True(claims.RootElement.GetProperty("email_verified").GetBoolean());
        Assert.False(claims.RootElement.TryGetProperty("name", out _), "name needs the profile scope.");
    }

    [Fact]
    public async Task A_new_security_stamp_revokes_refresh_tokens()
    {
        var (browser, client, _, tokens) = await SignInAsync("openid offline_access");
        using var _ = browser;

        // What a password change or "sign out everywhere" does.
        var userId = (await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.IdentityToken!, client.ClientId)).Subject;
        await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
            await users.UpdateSecurityStampAsync((await users.FindByIdAsync(userId))!));

        var response = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("invalid_grant", await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task The_server_s_own_claims_never_reach_tokens_or_userinfo()
    {
        // An administrator's session carries both: the tenant it belongs to, and the administrator flag.
        var (browser, client, api, tokens) = await SignInAsync("openid email profile offline_access", isAdministrator: true);
        using var _ = browser;

        var accessToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.AccessToken, audience: api);
        var identityToken = await Oidc.ValidateAsync(browser.Http, factory.Tenant, tokens.IdentityToken!, audience: client.ClientId);
        using var request = new HttpRequestMessage(HttpMethod.Get, factory.Tenant.Url("connect/userinfo"));
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", tokens.AccessToken);
        var userinfo = await (await browser.Http.SendAsync(request, TestContext.Current.CancellationToken)).Content
            .ReadAsStringAsync(TestContext.Current.CancellationToken);

        Assert.DoesNotContain(accessToken.Claims, claim => claim.Type.StartsWith("authserver_", StringComparison.Ordinal));
        Assert.DoesNotContain(identityToken.Claims, claim => claim.Type.StartsWith("authserver_", StringComparison.Ordinal));
        Assert.DoesNotContain("authserver_", userinfo);
    }

    private async Task<(TestBrowser Browser, TestClient Client, string Api, TokenSet Tokens)> SignInAsync(string scopes, bool isAdministrator = false)
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(factory.Tenant, isAdministrator: isAdministrator);
        var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();

        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"{scopes} {api}", pkce, user.Email!, TestData.Password);
        return (browser, client, api, await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce));
    }

    private static string[] ScopesOf(Microsoft.IdentityModel.JsonWebTokens.JsonWebToken token) =>
        [.. token.Claims.Where(claim => claim.Type == "scope").SelectMany(claim => claim.Value.Split(' '))];
}
