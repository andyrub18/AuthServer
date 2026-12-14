using System.Net;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.IntegrationTests;

/// <summary>
/// Nothing secret or personal reaches the logs, even with OpenIddict at Trace, where it logs every token it creates or validates with
/// its claims (CLAUDE.md rule 7, ADR-0005).
/// </summary>
public sealed class TraceLoggingTests(AuthServerFactory factory)
{
    [Fact]
    public async Task At_trace_level_no_token_secret_email_or_security_stamp_reaches_the_logs()
    {
        await using var traced = factory.WithTraceLogging();
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var apiClient = await factory.CreateApiClientAsync(factory.Tenant, api);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential, api);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = AuthServerFactory.CreateBrowser(traced);
        var pkce = Pkce.Create();

        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"openid email profile offline_access {api}", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        var refreshed = await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!);
        var answer = await Oidc.IntrospectAsync(browser.Http, apiClient, refreshed.AccessToken);
        var tampered = refreshed.AccessToken[..^8] + "AAAAAAAA";
        var refused = await Oidc.IntrospectAsync(browser.Http, apiClient, tampered);
        using var revoke = await Oidc.RevokeAsync(browser.Http, client, refreshed.RefreshToken!);
        var serviceToken = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersRead);
        using var read = await AdminApi.SendAsync(browser.Http, factory.Tenant, serviceToken, HttpMethod.Get, $"users/{user.Id}");
        var stamp = await factory.UseAsync<UserManager<User>, string>(factory.Tenant, async users =>
            await users.GetSecurityStampAsync((await users.FindByIdAsync(user.Id.ToString()))!));

        Assert.True(answer.GetProperty("active").GetBoolean());
        Assert.False(refused.GetProperty("active").GetBoolean());
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.True(factory.Logs.Contains("JSON Web Token was successfully created: [redacted]"), "OpenIddict's trace entries weren't captured.");
        var secrets = new Dictionary<string, string>
        {
            ["the code"] = code,
            ["the access token"] = tokens.AccessToken,
            ["the identity token"] = tokens.IdentityToken!,
            ["the refresh token"] = tokens.RefreshToken!,
            ["the refreshed access token"] = refreshed.AccessToken,
            ["a tampered token, with its validation error"] = tampered,
            ["the refreshed refresh token"] = refreshed.RefreshToken!,
            ["the service token"] = serviceToken,
            ["the client secret"] = client.Secret!,
            ["the API's secret"] = apiClient.Secret!,
            ["the email address"] = user.Email!,
            ["the security stamp"] = stamp,
        };
        Assert.All(secrets, secret => Assert.False(factory.Logs.Contains(secret.Value), $"{secret.Key} reached the logs."));
    }
}
