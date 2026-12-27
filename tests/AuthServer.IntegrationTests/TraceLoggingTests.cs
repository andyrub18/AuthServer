using System.Net;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.IntegrationTests;

/// <summary>
/// Nothing secret or personal reaches the logs, even with OpenIddict at Trace, where it logs every token it creates or validates with
/// its claims (CLAUDE.md rule 7, ADR-0005), nor with ASP.NET Core at Trace, where Razor Pages logs every argument of a page's handler.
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

    [Fact]
    public async Task At_trace_level_nothing_typed_or_signed_on_the_passkey_pages_reaches_the_logs()
    {
        await using var traced = factory.WithTraceLogging("Microsoft.AspNetCore");
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var (add, code) = (factory.Tenant.Url("Auth/Account/PasskeyAdd"), factory.Tenant.Url("Auth/Account/LoginCode"));
        var secrets = new Dictionary<string, string> { ["the password"] = TestData.Password, ["the email address"] = user.Email! };
        using var browser = AuthServerFactory.CreateBrowser(traced);
        await browser.SignInWithCodeAsync(factory.Tenant, user.Email!, authenticator.RecoveryCodes[0]);

        // Adding: a wrong code, a right one, then the passkey and its name.
        secrets["a wrong code when adding"] = TestData.Unique("wrong");
        await browser.SubmitFormAsync(add, ("Password", TestData.Password), ("Code", secrets["a wrong code when adding"]));
        secrets["a recovery code"] = authenticator.RecoveryCodes[1];
        var asked = await browser.SubmitFormAsync(add, ("Password", TestData.Password), ("Code", authenticator.RecoveryCodes[1]));
        var question = Passkeys.QuestionOn(await asked.Content.ReadAsStringAsync(TestContext.Current.CancellationToken));
        var passkey = new SoftPasskey();
        secrets["the passkey's name"] = TestData.Unique("Private name");
        (secrets["the new passkey"], secrets["its challenge"]) = (passkey.Create(question.Options), question.Challenge);
        await browser.PostWithTokenFromAsync(add, $"{add}?handler=Passkey",
            ("Name", secrets["the passkey's name"]), ("PasskeyAnswer", secrets["the new passkey"]), ("PasskeyChallenge", question.Challenge));
        var stored = Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, user.Id));

        // Signing in with it alone, then after the password.
        using var alone = AuthServerFactory.CreateBrowser(traced);
        question = await alone.AskedForPasskeyAsync(factory.Tenant.Url("Auth/Account/Login"));
        (secrets["an answer on the sign-in page"], secrets["the sign-in page's challenge"]) = (passkey.Sign(question.Options), question.Challenge);
        var signedIn = await alone.PostPasskeyAsync(factory.Tenant, secrets["an answer on the sign-in page"], question.Challenge);
        using var second = AuthServerFactory.CreateBrowser(traced);
        await second.TypePasswordAsync(factory.Tenant, user.Email!);
        question = await second.AskedForPasskeyAsync(code);
        (secrets["an answer at the second step"], secrets["the second step's challenge"]) = (passkey.Sign(question.Options), question.Challenge);
        var secondStep = await second.PostWithTokenFromAsync(code, $"{code}?handler=Passkey",
            ("PasskeyAnswer", secrets["an answer at the second step"]), ("PasskeyChallenge", question.Challenge));

        secrets["a wrong code when removing"] = TestData.Unique("wrong");
        await browser.SubmitFormAsync(factory.Tenant.Url($"Auth/Account/PasskeyRemove/{stored.Id}"),
            ("Password", TestData.Password), ("Code", secrets["a wrong code when removing"]));

        Assert.Equal((HttpStatusCode.Redirect, HttpStatusCode.Redirect), (signedIn.StatusCode, secondStep.StatusCode));
        Assert.True(factory.Logs.Contains("Executing handler method"), "ASP.NET Core's trace entries weren't captured.");
        Assert.Equal([], secrets.Where(secret => factory.Logs.Contains(secret.Value)).Select(secret => secret.Key));
    }
}
