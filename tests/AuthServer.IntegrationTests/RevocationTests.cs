using System.Net;
using System.Text.Json;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.IntegrationTests;

/// <summary>Clients give their own tokens back at the revocation endpoint (RFC 7009, ADR-0005).</summary>
public sealed class RevocationTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Revoking_a_refresh_token_ends_its_whole_grant()
    {
        var (client, api, user, tokens) = await SignInAsync(ClientType.Confidential);
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, client, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal("invalid_grant", await RefreshErrorAsync(browser, client, tokens.RefreshToken!));
        Assert.False((await Oidc.IntrospectAsync(browser.Http, api, tokens.AccessToken)).GetProperty("active").GetBoolean());
        // Both the grant and each of its tokens: either alone would refuse the tokens, so each is checked on its own.
        Assert.Equal(Statuses.Revoked, Assert.Single(await factory.GrantStatusesAsync(factory.Tenant, user.Id, AuthorizationTypes.AdHoc)));
        Assert.All(await factory.TokenStatusesAsync(factory.Tenant, user.Id), status => Assert.Equal(Statuses.Revoked, status));
    }

    // Each sign-in is its own grant: signing out of one device by revoking its refresh token leaves the others signed in.
    [Fact]
    public async Task Revoking_one_sign_in_s_refresh_token_leaves_the_user_s_other_sign_ins()
    {
        var scope = await factory.CreateApiScopeAsync(factory.Tenant);
        var api = await factory.CreateApiClientAsync(factory.Tenant, scope);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, scope);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var laptop = await SignInAsync(client, user, $"openid offline_access {scope}");
        var phone = await SignInAsync(client, user, $"openid offline_access {scope}");
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, client, laptop.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal("invalid_grant", await RefreshErrorAsync(browser, client, laptop.RefreshToken!));
        Assert.True((await Oidc.IntrospectAsync(browser.Http, api, phone.AccessToken)).GetProperty("active").GetBoolean());
        Assert.NotNull((await Oidc.RefreshAsync(browser.Http, client, phone.RefreshToken!)).AccessToken);
    }

    [Fact]
    public async Task A_public_client_revokes_its_refresh_token_with_its_client_id_alone()
    {
        var (client, _, _, tokens) = await SignInAsync(ClientType.Public);
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, client, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal("invalid_grant", await RefreshErrorAsync(browser, client, tokens.RefreshToken!));
    }

    [Fact]
    public async Task A_client_can_t_revoke_another_client_s_token()
    {
        var (client, _, _, tokens) = await SignInAsync(ClientType.Public);
        var other = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        // RFC 7009: a token the caller can't revoke gets the same answer as a revoked one, and nothing changes.
        using var revoke = await Oidc.RevokeAsync(browser.Http, other, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.NotNull((await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!)).AccessToken);
    }

    // OpenIddict lets any client revoke an access token that names no audience; here only the client it was issued to can.
    [Fact]
    public async Task A_client_can_t_revoke_another_client_s_token_that_names_no_api()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var other = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var tokens = await SignInAsync(client, await factory.CreateUserAsync(factory.Tenant), "openid");
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, other, tokens.AccessToken);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal(HttpStatusCode.OK, await Oidc.UserInfoStatusAsync(browser.Http, factory.Tenant, tokens.AccessToken));
    }

    [Fact]
    public async Task Revoking_an_access_token_leaves_the_rest_of_the_grant()
    {
        var (client, api, _, tokens) = await SignInAsync(ClientType.Public);
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, client, tokens.AccessToken);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.False((await Oidc.IntrospectAsync(browser.Http, api, tokens.AccessToken)).GetProperty("active").GetBoolean());
        Assert.Equal(HttpStatusCode.Unauthorized, await Oidc.UserInfoStatusAsync(browser.Http, factory.Tenant, tokens.AccessToken));
        Assert.NotNull((await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!)).AccessToken);
    }

    [Fact]
    public async Task A_service_client_revokes_its_token_and_the_admin_api_refuses_it_at_once()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersRead);
        var path = $"users/{Guid.NewGuid()}";
        Assert.Equal(HttpStatusCode.NotFound, (await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, path)).StatusCode);

        using var revoke = await Oidc.RevokeAsync(browser.Http, service, token);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, path)).StatusCode);
    }

    [Fact]
    public async Task An_api_client_only_introspects()
    {
        var (_, api, _, tokens) = await SignInAsync(ClientType.Public);
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, api, tokens.AccessToken);

        using var document = JsonDocument.Parse(await revoke.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal("unauthorized_client", document.RootElement.GetProperty("error").GetString());
        Assert.True((await Oidc.IntrospectAsync(browser.Http, api, tokens.AccessToken)).GetProperty("active").GetBoolean());
    }

    /// <summary>A user signed in to a client of <paramref name="type"/> with offline access and an API's scope, and that API's client.</summary>
    private async Task<(TestClient Client, TestClient Api, User User, TokenSet Tokens)> SignInAsync(ClientType type)
    {
        var scope = await factory.CreateApiScopeAsync(factory.Tenant);
        var api = await factory.CreateApiClientAsync(factory.Tenant, scope);
        var client = await factory.CreateClientAsync(factory.Tenant, type, scope);
        var user = await factory.CreateUserAsync(factory.Tenant);
        return (client, api, user, await SignInAsync(client, user, $"openid offline_access {scope}"));
    }

    /// <summary>One sign-in of <paramref name="user"/> to <paramref name="client"/>, in a browser of its own.</summary>
    private async Task<TokenSet> SignInAsync(TestClient client, User user, string scope)
    {
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, scope, pkce, user.Email!, TestData.Password);
        return await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
    }

    private static async Task<string?> RefreshErrorAsync(TestBrowser browser, TestClient client, string refreshToken)
    {
        using var response = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", refreshToken));
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(Cancellation));
        return document.RootElement.TryGetProperty("error", out var error) ? error.GetString() : null;
    }
}
