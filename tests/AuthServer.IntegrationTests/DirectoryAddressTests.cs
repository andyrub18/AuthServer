using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0033: a user whom a directory manages gets no link that they ask for themselves while nobody has proven their address. Whoever holds
/// the directory's secret could have set it to one of theirs, and would get in with the link.
/// </summary>
public sealed class DirectoryAddressTests(AuthServerFactory factory)
{
    private const string AskAdministrator =
        "Your organization changed your email address, and it isn&#x27;t confirmed yet. Ask your administrator to send you a link.";

    private const string NewPassword = "Brand-new-Passw0rd";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("a user with a password")]
    [InlineData("a user of a required provider")]
    [InlineData("a user whom the directory made")]
    [InlineData("a user whose directory's client was deleted since")]
    public async Task Changing_an_address_and_asking_for_a_forgotten_password_lets_no_one_in(string victim)
    {
        var directory = await factory.CreateDirectoryAsync();
        var connection = await factory.ConnectAsync(directory.Tenant, change: input => input with { Required = true });
        using var thief = factory.CreateBrowser();
        Guid id;
        if (victim == "a user whom the directory made")
        {
            id = Scim.IdOf(await directory.CreateUserAsync(thief.Http, NewEmail()));
        }
        else if (victim == "a user of a required provider")
        {
            var address = connection.NewEmail();
            id = (await factory.CreateUserAsync(directory.Tenant, email: address)).Id;
            using var owner = factory.CreateBrowser();
            await owner.SignInWithProviderAsync(connection, connection.Person(address, null));
        }
        else
        {
            id = (await factory.CreateUserAsync(directory.Tenant)).Id;
        }

        // The directory's secret, then public pages alone.
        var stolen = NewEmail();
        await MoveAsync(directory, thief, id, stolen);
        if (victim == "a user whose directory's client was deleted since")
            await DeleteClientAsync(directory);
        var answer = await ForgotPasswordAsync(thief, directory.Tenant, stolen);

        Assert.Empty(await factory.LinksOfAsync(directory.Tenant, id));
        // The answer that any address gets, and still no email once a later one went.
        Assert.Equal(await ForgotPasswordAsync(thief, directory.Tenant, NewEmail()), answer);
        var other = await factory.CreateUserAsync(directory.Tenant);
        await ForgotPasswordAsync(thief, directory.Tenant, other.Email!);
        await factory.Emails.WaitForAsync(other.Email!);
        Assert.Empty(factory.Emails.SentTo(stolen));
    }

    [Theory]
    [InlineData("password")]
    [InlineData("passkey")]
    [InlineData("provider")]
    public async Task The_users_own_sign_in_sends_no_confirmation_link_to_the_new_address(string method)
    {
        var directory = await factory.CreateDirectoryAsync();
        var connection = await factory.ConnectAsync(directory.Tenant);
        var (address, stolen) = (connection.NewEmail(), NewEmail());
        var user = await factory.CreateUserAsync(directory.Tenant, email: address);
        var person = connection.Person(address, null);
        using var browser = factory.CreateBrowser();
        var passkey = await factory.AddPasskeyAsync(directory.Tenant, user.Id);
        await browser.SignInWithProviderAsync(connection, person);
        await MoveAsync(directory, browser, user.Id, stolen);

        if (method == "provider")
        {
            var response = await browser.UseProviderAsync(connection, person);
            await browser.AssertNotSignedInAsync(connection, response, "ask_administrator");
            Assert.Contains(AskAdministrator, await ReadAsync(await browser.GetAsync(Oidc.PathOf(response.Headers.Location!))));
        }
        else
        {
            var response = method == "password"
                ? await browser.TypePasswordAsync(directory.Tenant, stolen)
                : await browser.UsePasskeyAsync(directory.Tenant, passkey);
            Assert.Contains(AskAdministrator, await ReadAsync(response));
        }

        // The link is made and sent before the page answers, so there is nothing to wait for.
        Assert.Empty(await factory.LinksOfAsync(directory.Tenant, user.Id));
        Assert.Empty(factory.Emails.SentTo(stolen));
        Assert.Equal(0, await factory.SessionCountAsync(directory.Tenant, user.Id));
    }

    [Fact]
    public async Task A_link_from_an_administrator_proves_the_address_and_the_user_asks_for_their_own_again()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var user = await factory.CreateUserAsync(directory.Tenant);
        var renamed = NewEmail();
        await MoveAsync(directory, browser, user.Id, renamed);

        // From the console, whose page says why the user can't do without it.
        using var console = await AdministratorAsync(directory.Tenant);
        var page = directory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");
        var waiting = await ReadAsync(await console.GetAsync(page));
        Assert.Contains("they can't ask for a link", waiting);
        await console.PostWithTokenFromAsync(page, $"{page}?handler=SendLink", ("purpose", nameof(ActionPurpose.EmailVerification)));
        var link = factory.LinkSentTo(renamed);
        await browser.PostWithTokenFromAsync(link, directory.Tenant.Url("Auth/Account/Action"), ("Token", TestData.SecretOf(link)));

        Assert.Equal(HttpStatusCode.Redirect, (await browser.TypePasswordAsync(directory.Tenant, renamed)).StatusCode);
        Assert.Equal(1, await factory.SessionCountAsync(directory.Tenant, user.Id));
        Assert.DoesNotContain("they can't ask for a link", await ReadAsync(await console.GetAsync(page)));
        // Proven: forgot password is theirs again.
        await ForgotPasswordAsync(browser, directory.Tenant, renamed);
        Assert.Equal(ActionPurpose.PasswordReset, Assert.Single(await factory.LinksOfAsync(directory.Tenant, user.Id), token => token.UsedAt is null).Purpose);
    }

    [Fact]
    public async Task An_invitation_from_a_back_end_lets_in_a_user_whom_the_directory_made()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var email = NewEmail();
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, email));
        var token = await Oidc.ClientCredentialsAsync(
            browser.Http, await factory.CreateServiceClientAsync(directory.Tenant, AdminScopes.UsersManage), AdminScopes.UsersManage);

        using var sent = await AdminApi.SendAsync(browser.Http, directory.Tenant, token, HttpMethod.Post, $"users/{id}/action-email",
            new { actions = new[] { UserActions.VerifyEmail, UserActions.SetPassword } });
        Assert.Equal(HttpStatusCode.NoContent, sent.StatusCode);
        var link = factory.LinkSentTo(email);
        await browser.PostWithTokenFromAsync(link, directory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", NewPassword), ("Input.ConfirmPassword", NewPassword));

        Assert.Equal(HttpStatusCode.Redirect, (await browser.TypePasswordAsync(directory.Tenant, email, NewPassword)).StatusCode);
        Assert.Equal(1, await factory.SessionCountAsync(directory.Tenant, id));
    }

    [Fact]
    public async Task The_tenants_provider_proves_the_new_address_of_someone_it_already_signs_in()
    {
        var directory = await factory.CreateDirectoryAsync();
        var connection = await factory.ConnectAsync(directory.Tenant);
        var (address, renamed, subject) = (connection.NewEmail(), connection.NewEmail(), TestData.Unique("subject"));
        var user = await factory.CreateUserAsync(directory.Tenant, email: address);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, connection.Person(address, subject));
        await MoveAsync(directory, browser, user.Id, renamed);

        // Renamed at the provider too, as the directory is the same.
        await browser.SignInWithProviderAsync(connection, connection.Person(renamed, subject));

        Assert.True((await factory.StoredUserAsync(directory.Tenant, user.Id))!.EmailConfirmed);
        await ForgotPasswordAsync(browser, directory.Tenant, renamed);
        Assert.Equal(ActionPurpose.PasswordReset, Assert.Single(await factory.LinksOfAsync(directory.Tenant, user.Id)).Purpose);
    }

    private static string NewEmail() => $"{TestData.Unique("moved")}@example.test";

    private static async Task MoveAsync(TestDirectory directory, TestBrowser browser, Guid userId, string email) =>
        await Scim.ReadAsync(await directory.PatchAsync(browser.Http, userId,
            $$"""{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": "{{email}}" }"""));

    // The page without its form's token, which differs each time.
    private static async Task<string> ForgotPasswordAsync(TestBrowser browser, TestTenant tenant, string email)
    {
        var page = await ReadAsync(await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", email)));
        Assert.Contains("If an account uses this address, we&#x27;ve sent it a link to set a new password.", page);
        var main = page.IndexOf("<main", StringComparison.Ordinal);
        return page[main..page.IndexOf("</main>", main, StringComparison.Ordinal)];
    }

    private Task DeleteClientAsync(TestDirectory directory) =>
        factory.UseAsync<ClientService, bool>(directory.Tenant, async clients =>
        {
            var id = (await clients.ListAsync(Cancellation)).Single(row => row.ClientId == directory.Client.ClientId).Id;
            return (await clients.DeleteAsync(id, forAdminApi: false, Cancellation)).Succeeded;
        });

    private async Task<TestBrowser> AdministratorAsync(TestTenant tenant)
    {
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return browser;
    }

    private static async Task<string> ReadAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await response.Content.ReadAsStringAsync(Cancellation);
    }
}
