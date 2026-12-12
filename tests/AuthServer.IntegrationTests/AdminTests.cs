using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

public sealed partial class AdminTests(AuthServerFactory factory)
{
    [Fact]
    public async Task Admin_pages_require_an_administrator()
    {
        using var anonymous = factory.CreateBrowser();
        var response = await anonymous.GetAsync("/Auth/Admin/Clients");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/Auth/Account/Login", Oidc.PathOf(response.Headers.Location!));

        var user = await factory.CreateUserAsync();
        using var regularUser = factory.CreateBrowser();
        await regularUser.SignInAsync(user.Email!, TestData.Password);
        response = await regularUser.GetAsync("/Auth/Admin/Clients");
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.StartsWith("/Auth/Account/AccessDenied", Oidc.PathOf(response.Headers.Location!));

        using var administrator = factory.CreateBrowser();
        await administrator.SignInAsync(AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        response = await administrator.GetAsync("/Auth/Admin/Clients");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task A_confidential_client_created_in_the_admin_keeps_its_secret_when_edited()
    {
        using var administrator = factory.CreateBrowser();
        await administrator.SignInAsync(AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var clientId = TestData.Unique("web");

        var response = await administrator.SubmitFormAsync("/Auth/Admin/Clients/Create",
            ("Input.ClientId", clientId),
            ("Input.DisplayName", "Web app"),
            ("Input.Type", nameof(ClientType.Confidential)),
            ("Input.RedirectUris", $"https://{clientId}.test/callback"));

        var page = await response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
        var secret = ClientSecret().Match(page);
        Assert.True(secret.Success, "The new client's secret should be shown once.");
        Assert.True(await SecretIsValidAsync(clientId, secret.Groups[1].Value));

        var id = await factory.UseAsync<IOpenIddictApplicationManager, string?>(async applications =>
            await applications.GetIdAsync((await applications.FindByClientIdAsync(clientId))!));
        var update = await factory.UseAsync<ClientService, AdminResult>(clients => clients.UpdateAsync(
            id!, new ClientUpdate("Renamed web app", [$"https://{clientId}.test/callback"], [], []), TestContext.Current.CancellationToken));

        Assert.True(update.Succeeded, string.Join(" ", update.Errors));
        Assert.True(await SecretIsValidAsync(clientId, secret.Groups[1].Value));
    }

    [Fact]
    public async Task Scopes_report_success_and_reject_duplicates_and_standard_names()
    {
        var name = await factory.CreateApiScopeAsync();
        var scopeId = await factory.UseAsync<IOpenIddictScopeManager, string?>(async scopes =>
            await scopes.GetIdAsync((await scopes.FindByNameAsync(name))!));

        var update = await factory.UseAsync<ScopeService, AdminResult>(scopes =>
            scopes.UpdateAsync(scopeId!, new ScopeUpdate("Renamed", "A description", ["orders-api"]), TestContext.Current.CancellationToken));
        var duplicate = await CreateScopeAsync(name);
        var standard = await CreateScopeAsync("openid");

        Assert.True(update.Succeeded, string.Join(" ", update.Errors));
        Assert.False(duplicate.Succeeded);
        Assert.False(standard.Succeeded);
    }

    private Task<AdminResult<string>> CreateScopeAsync(string name) =>
        factory.UseAsync<ScopeService, AdminResult<string>>(scopes =>
            scopes.CreateAsync(new ScopeInput(name, null, null, []), TestContext.Current.CancellationToken));

    private Task<bool> SecretIsValidAsync(string clientId, string secret) =>
        factory.UseAsync<IOpenIddictApplicationManager, bool>(async applications =>
            await applications.ValidateClientSecretAsync((await applications.FindByClientIdAsync(clientId))!, secret));

    [GeneratedRegex("id=\"client-secret\">([^<]+)<")]
    private static partial Regex ClientSecret();
}
