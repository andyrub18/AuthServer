using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>An authenticator app set up for a test user: its key, for <see cref="Totp.Code"/>, and the recovery codes shown once.</summary>
/// <param name="SpentCode">The code that confirmed the setup. Computed again later, it may be the next step's, which is still good.</param>
public sealed record Authenticator(string Key, IReadOnlyList<string> RecoveryCodes, string SpentCode);

/// <summary>
/// Two-step sign-in (ADR-0021) for tests. A code is accepted once: an authenticator set up here confirmed step 0's code, so a test
/// types later steps (<c>Totp.Code(key, 1)</c>, then 2), which stay apart however the clock moves.
/// </summary>
public static partial class TwoStep
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Sets up an authenticator app for the user, through the service the account page calls.</summary>
    public static async Task<Authenticator> SetUpAuthenticatorAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var stored = await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindAsync(tenant.Id);
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(stored!));
        var users = scope.ServiceProvider.GetRequiredService<UserManager<User>>();
        var authenticators = scope.ServiceProvider.GetRequiredService<AuthenticatorService>();

        var user = await users.FindByIdAsync(userId.ToString());
        var key = authenticators.NewKey();
        var code = Totp.Code(key);
        var setup = await authenticators.EnableAsync(user!, key, code, keptSessionId: null);
        Assert.Equal(SetupOutcome.Enabled, setup.Outcome);
        return new Authenticator(key, setup.RecoveryCodes, code);
    }

    /// <summary>A tenant of the test's own that requires a second factor.</summary>
    public static async Task<TestTenant> CreateTenantRequiringMfaAsync(this AuthServerFactory factory)
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.RequireMfaAsync(tenant, required: true);
        return tenant;
    }

    public static Task RequireMfaAsync(this AuthServerFactory factory, TestTenant tenant, bool required) =>
        factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(Mfa: required ? MfaPolicy.Required : MfaPolicy.Optional));

    /// <summary>A user's own requirement (ADR-0028), as the console and the admin API set it.</summary>
    public static Task RequireMfaOfAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId, bool required = true) =>
        factory.UseAsync<UserAdminService, bool>(tenant, async users =>
        {
            var result = await users.UpdateAsync((await users.FindAsync(userId))!, new UserChanges(MfaRequired: required), Cancellation);
            Assert.True(result.Succeeded);
            return true;
        });

    /// <summary>The password step on the sign-in page.</summary>
    public static Task<HttpResponseMessage> TypePasswordAsync(this TestBrowser browser, TestTenant tenant, string email, string password = TestData.Password) =>
        browser.SubmitFormAsync(tenant.Url("Auth/Account/Login"), ("Input.Email", email), ("Input.Password", password));

    /// <summary>The second step: posts <paramref name="code"/> on the code page, which the browser must have reached.</summary>
    public static Task<HttpResponseMessage> TypeCodeAsync(this TestBrowser browser, TestTenant tenant, string code) =>
        // The token from the sign-in page: the code page itself redirects once its step is gone.
        browser.PostWithTokenFromAsync(tenant.Url("Auth/Account/Login"), tenant.Url("Auth/Account/LoginCode"), ("Code", code));

    /// <summary>Signs in with the password, then <paramref name="code"/>, and checks the session opened.</summary>
    public static async Task SignInWithCodeAsync(this TestBrowser browser, TestTenant tenant, string email, string code)
    {
        var password = await browser.TypePasswordAsync(tenant, email);
        Assert.Equal(tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(password.Headers.Location!));
        var response = await browser.TypeCodeAsync(tenant, code);
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    /// <summary>The key a setup page shows, without its spaces, and the protected copy its form posts back.</summary>
    public static (string Key, string SetupKey) KeyOn(string page)
    {
        var key = ShownKey().Match(page);
        var field = SetupKeyField().Match(page);
        Assert.True(key.Success && field.Success, "No new key on the page.");
        return (key.Groups[1].Value.Replace(" ", "", StringComparison.Ordinal), WebUtility.HtmlDecode(field.Groups[1].Value));
    }

    /// <summary>The recovery codes a page shows.</summary>
    public static IReadOnlyList<string> RecoveryCodesOn(string page) =>
        [.. ShownRecoveryCode().Matches(page).Select(match => match.Groups[1].Value)];

    public static Task<int> SessionCountAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<AuthServerDbContext, int>(tenant, db => db.Sessions.CountAsync(session => session.UserId == userId, Cancellation));

    public static Task<User?> StoredUserAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<UserManager<User>, User?>(tenant, users => users.FindByIdAsync(userId.ToString()));

    [GeneratedRegex("<code class=\"key\">([A-Z2-7 ]+)</code>")]
    private static partial Regex ShownKey();

    [GeneratedRegex("name=\"SetupKey\" value=\"([^\"]+)\"")]
    private static partial Regex SetupKeyField();

    [GeneratedRegex("<li><code>([A-Z0-9]{5}-[A-Z0-9]{5})</code></li>")]
    private static partial Regex ShownRecoveryCode();
}
