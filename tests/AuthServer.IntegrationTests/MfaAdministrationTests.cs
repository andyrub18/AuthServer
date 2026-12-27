using System.Net;
using System.Text;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0021: administrators remove a user's authenticator app (someone who lost both their phone and their codes), in the console
/// and through the admin API, and set the tenant's requirement. Removing ends the user's sessions and refresh tokens. On another
/// administrator, the console asks for one's own password, and a code when one has an authenticator, as for ADR-0011's actions.
/// </summary>
public sealed class MfaAdministrationTests(AuthServerFactory factory)
{
    private const string MissingPassword = "this action on another administrator asks for it";
    private const string MissingCode = "Type a code from your authenticator app, or a recovery code, with your password: this action asks for it.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_administrator_removes_a_user_s_authenticator_which_ends_their_sessions_and_refresh_tokens()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var userBrowser = factory.CreateBrowser();
        var refreshToken = await RefreshTokenAsync(userBrowser, client, user, Totp.Code(authenticator.Key, 1));
        var (administrator, admin) = await SignInAsAdministratorAsync();
        using var _ = administrator;
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");
        Assert.Contains("handler=RemoveMfa", await administrator.Http.GetStringAsync(edit, Cancellation));

        var response = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa");

        Assert.Equal($"{edit}?done=mfa_removed", Oidc.PathOf(response.Headers.Location!));
        Assert.False((await factory.StoredUserAsync(factory.Tenant, user.Id))!.TwoFactorEnabled);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var refreshed = await Oidc.PostTokenRequestAsync(userBrowser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", refreshToken));
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        var removed = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserMfaRemoved);
        Assert.Equal((AuditActorTypes.User, admin.Id.ToString()), (removed.ActorType, removed.ActorId));

        // The user signs in with the password alone.
        using var later = factory.CreateBrowser();
        await later.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task Removing_another_administrator_s_authenticator_asks_for_one_s_own_password()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, other.Id);
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{other.Id}");

        var without = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa");
        Assert.Contains(MissingPassword, await without.Content.ReadAsStringAsync(Cancellation));
        Assert.True((await factory.StoredUserAsync(factory.Tenant, other.Id))!.TwoFactorEnabled);

        var with = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa", ("YourPassword", TestData.Password));

        Assert.Equal($"{edit}?done=mfa_removed", Oidc.PathOf(with.Headers.Location!));
        Assert.False((await factory.StoredUserAsync(factory.Tenant, other.Id))!.TwoFactorEnabled);
    }

    [Fact]
    public async Task An_administrator_can_t_remove_their_own_authenticator_in_the_console()
    {
        var admin = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, admin.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, admin.Email!, Totp.Code(authenticator.Key, 1));
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{admin.Id}");

        var response = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa",
            ("YourPassword", TestData.Password), ("YourCode", Totp.Code(authenticator.Key, 2)));

        Assert.Contains("Remove your own authenticator app and passkeys on your account page.", await response.Content.ReadAsStringAsync(Cancellation));
        Assert.True((await factory.StoredUserAsync(factory.Tenant, admin.Id))!.TwoFactorEnabled);
    }

    [Fact]
    public async Task An_administrator_with_an_authenticator_types_a_code_for_an_action_on_another_administrator()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var admin = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, admin.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, admin.Email!, Totp.Code(authenticator.Key, 1));
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{other.Id}");
        Assert.Contains("name=\"YourCode\"", await browser.Http.GetStringAsync(edit, Cancellation));

        var passwordOnly = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable", ("YourPassword", TestData.Password));
        Assert.Contains(MissingCode, await passwordOnly.Content.ReadAsStringAsync(Cancellation));
        var wrongCode = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable",
            ("YourPassword", TestData.Password), ("YourCode", Totp.WrongCode(authenticator.Key)));
        Assert.Contains("That isn&#x27;t your password or code", await wrongCode.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(UserStatus.Active, (await factory.StoredUserAsync(factory.Tenant, other.Id))!.Status);

        var disabled = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable",
            ("YourPassword", TestData.Password), ("YourCode", Totp.Code(authenticator.Key, 2)));

        Assert.Equal(HttpStatusCode.Redirect, disabled.StatusCode);
        Assert.Equal(UserStatus.Disabled, (await factory.StoredUserAsync(factory.Tenant, other.Id))!.Status);
        var refused = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(admin.Id)),
            e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal(AuditReasons.WrongCode, refused.Reason);
    }

    [Fact]
    public async Task The_admin_API_says_whether_a_user_has_an_authenticator_and_resets_it()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        using var browser = factory.CreateBrowser();
        var refreshToken = await RefreshTokenAsync(browser, client, user, Totp.Code(authenticator.Key, 1));
        var token = await TokenAsync(factory.Tenant, AdminScopes.UsersManage);

        var before = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{user.Id}"));
        var reset = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/mfa/reset");
        var after = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{user.Id}"));
        var again = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/mfa/reset");

        Assert.True(before.GetProperty("mfaEnabled").GetBoolean());
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        Assert.False(after.GetProperty("mfaEnabled").GetBoolean());
        Assert.Equal(HttpStatusCode.NoContent, again.StatusCode);
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        var refreshed = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", refreshToken));
        Assert.Equal(HttpStatusCode.BadRequest, refreshed.StatusCode);
        var removed = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserMfaRemoved);
        Assert.Equal(AuditActorTypes.Client, removed.ActorType);
    }

    [Fact]
    public async Task The_admin_API_resets_no_administrator_and_no_unknown_user()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, administrator.Id);
        var token = await TokenAsync(factory.Tenant, AdminScopes.UsersManage);
        var readOnly = await TokenAsync(factory.Tenant, AdminScopes.UsersRead);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var protectedUser = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{administrator.Id}/mfa/reset");
        var unknown = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{Guid.NewGuid()}/mfa/reset");
        var notAllowed = await AdminApi.SendAsync(browser.Http, factory.Tenant, readOnly, HttpMethod.Post, $"users/{user.Id}/mfa/reset");

        Assert.Equal("user.protected", await AdminApi.ProblemCodeAsync(protectedUser));
        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(unknown));
        Assert.Equal(HttpStatusCode.Forbidden, notAllowed.StatusCode);
        Assert.True((await factory.StoredUserAsync(factory.Tenant, administrator.Id))!.TwoFactorEnabled);
    }

    [Fact]
    public async Task The_admin_API_sets_the_tenant_s_requirement()
    {
        var tenant = await factory.CreateTenantAsync();
        var token = await TokenAsync(tenant, AdminScopes.TenantManage);
        using var browser = factory.CreateBrowser();

        var before = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Get, "tenant"));
        var required = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, "tenant", Json("""{"mfa":"required"}"""));
        var cleared = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, "tenant", Json("""{"mfa":null}"""));
        var unknown = await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Patch, "tenant", Json("""{"mfa":"sometimes"}"""));

        Assert.Equal("optional", before.GetProperty("mfa").GetString());
        Assert.Equal("required", (await AdminApi.ReadJsonAsync(required)).GetProperty("mfa").GetString());
        Assert.Equal(HttpStatusCode.BadRequest, cleared.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, unknown.StatusCode);
        Assert.Equal(MfaPolicy.Required, (await factory.UseAsync<TenantSettingsService, TenantSettings>(tenant, settings => settings.GetAsync(Cancellation))).Mfa);
        var changed = Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged));
        Assert.Equal("mfa", AuditService.DataOf(changed)["fields"]);
    }

    [Fact]
    public async Task The_console_sets_the_tenant_s_requirement()
    {
        var tenant = await factory.CreateTenantAsync();
        var admin = await factory.CreateUserAsync(tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, admin.Email!, TestData.Password);
        var settings = tenant.Url("Auth/Admin/Settings");

        var response = await browser.SubmitFormAsync(settings,
            ("Input.Languages", "en"), ("Input.DefaultLanguage", "en"), ("Input.Mfa", "Required"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(MfaPolicy.Required, (await factory.UseAsync<TenantSettingsService, TenantSettings>(tenant, s => s.GetAsync(Cancellation))).Mfa);
    }

    private async Task<string> RefreshTokenAsync(TestBrowser browser, TestClient client, User user, string code)
    {
        var pkce = Pkce.Create();
        var authorize = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce));
        var login = Oidc.PathOf(authorize.Headers.Location!);
        await browser.SubmitFormAsync(login, ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        var returnUrl = Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri(new Uri("https://localhost"), login).Query)["ReturnUrl"].ToString();
        var signedIn = await browser.TypeCodeAsync(client.Tenant, code);
        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, Oidc.CodeFrom(await browser.GetAsync(returnUrl), client), pkce);
        return tokens.RefreshToken!;
    }

    private async Task<(TestBrowser Browser, User Administrator)> SignInAsAdministratorAsync()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        return (browser, administrator);
    }

    private async Task<string> TokenAsync(TestTenant tenant, string scope)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scope);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, scope);
    }

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");
}
