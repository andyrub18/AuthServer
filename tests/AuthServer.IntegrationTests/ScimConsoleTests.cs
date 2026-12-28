using System.Net;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>What the console shows of a directory (ADR-0032): the addresses to copy, and who manages and who disabled a user.</summary>
public sealed class ScimConsoleTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_directorys_client_shows_both_addresses_once_it_holds_the_scope()
    {
        var tenant = await factory.CreateTenantAsync();
        using var browser = await AdministratorAsync(tenant);
        var create = tenant.Url("Auth/Admin/Clients/Create");
        string[] addresses =
        [
            $"""<code id="scim-url">https://localhost{tenant.Url("scim/v2")}</code>""",
            $"""<code id="token-endpoint">https://localhost{tenant.Url("connect/token")}</code>""",
        ];

        var created = await ReadAsync(await browser.SubmitFormAsync(create, ("Input.ClientId", TestData.Unique("directory")), ("Input.DisplayName", "Directory"),
            ("Input.Type", "Service"), ("Input.Scopes", AdminScopes.ScimManage)));
        var service = await factory.CreateServiceClientAsync(tenant);
        var page = tenant.Url($"Auth/Admin/Clients/Edit/{await IdOfAsync(service)}");
        var without = await ReadAsync(await browser.GetAsync(page));
        var saved = await ReadAsync(await browser.SubmitFormAsync(page, ("Input.DisplayName", "Directory"), ("Input.Scopes", AdminScopes.ScimManage)));
        var with = await ReadAsync(await browser.GetAsync(page));

        Assert.All(addresses, address =>
        {
            Assert.Contains(address, created);
            Assert.DoesNotContain(address, without);
            // Its first admin scope: a new secret, with where to use it.
            Assert.Contains(address, saved);
            Assert.Contains(address, with);
        });
        Assert.Contains("id=\"client-secret\"", saved);
        // They work as they're shown.
        var directory = await factory.CreateDirectoryAsync(tenant);
        await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, "Users"));
    }

    [Fact]
    public async Task A_users_page_says_which_client_manages_them_and_whether_it_disabled_them()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = await AdministratorAsync(directory.Tenant);
        var url = directory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");
        async Task<string> PageAsync() => await ReadAsync(await browser.GetAsync(url));

        Assert.Contains("""<dd id="directory">None</dd>""", await PageAsync());
        await directory.PatchAsync(browser.Http, user.Id, """{ "op": "replace", "path": "active", "value": false }""");
        var disabled = await PageAsync();
        Assert.Contains($"""<dd id="directory">Managed by the client {directory.Client.ClientId}, with SCIM</dd>""", disabled);
        Assert.Contains("<dd>Disabled, by their directory</dd>", disabled);

        // Kept disabled: an administrator's from now on.
        var kept = await browser.PressAsync(disabled, "Keep disabled");
        Assert.Equal(HttpStatusCode.Redirect, kept.StatusCode);
        var page = await PageAsync();
        Assert.Contains("<dd>Disabled</dd>", page);
        Assert.DoesNotContain("Keep disabled", page);
        Assert.False(await directory.SetActiveAsync(browser.Http, user.Id, true));

        // The administrator's word is the last one, either way.
        Assert.Equal(HttpStatusCode.Redirect, (await browser.PressAsync(page, "Enable")).StatusCode);
        Assert.Contains("<dd>Active</dd>", await PageAsync());
    }

    [Fact]
    public async Task Deleting_a_directorys_client_says_that_its_users_stay()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = await AdministratorAsync(directory.Tenant);
        var user = Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test"));
        var url = directory.Tenant.Url($"Auth/Admin/Clients/Delete/{await IdOfAsync(directory.Client)}");
        var other = directory.Tenant.Url($"Auth/Admin/Clients/Delete/{await IdOfAsync(await factory.CreateServiceClientAsync(directory.Tenant))}");
        const string stays = "The users that a directory provisions with this client stay";

        Assert.Contains(stays, await ReadAsync(await browser.GetAsync(url)));
        Assert.DoesNotContain(stays, await ReadAsync(await browser.GetAsync(other)));
        Assert.Equal(HttpStatusCode.Redirect, (await browser.SubmitFormAsync(url)).StatusCode);

        Assert.Contains("the client that managed them was deleted", await ReadAsync(await browser.GetAsync(directory.Tenant.Url($"Auth/Admin/Users/Edit/{user}"))));
    }

    private async Task<TestBrowser> AdministratorAsync(TestTenant tenant)
    {
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return browser;
    }

    private Task<string> IdOfAsync(TestClient client) =>
        factory.UseAsync<ClientService, string>(client.Tenant, async clients =>
            (await clients.ListAsync(Cancellation)).Single(row => row.ClientId == client.ClientId).Id);

    private static async Task<string> ReadAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync(Cancellation);
    }
}
