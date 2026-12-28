using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0030 in the console and on the account page: administrators manage the tenant's connections, with their password each time, and
/// users' links. An administrator links their own account themselves, never by its address.
/// </summary>
public sealed class ProviderAdministrationTests(AuthServerFactory factory)
{
    private const string AsksPassword = "Type your password: changing how people sign in asks for it.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_administrator_creates_changes_and_deletes_a_connection()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var domain = $"{TestData.Unique("d")}.example.test";
        var secret = TestData.Unique("a client secret");
        var directory = Guid.NewGuid();

        var created = await browser.SubmitFormAsync(tenant.Url("Auth/Admin/Connections/Create"),
            ("Input.Kind", "Entra"), ("Input.DirectoryId", directory.ToString()), ("Input.Name", "Contoso"), ("Input.ClientId", "an-app"),
            ("ClientSecret", secret), ("Input.Domains", $"{domain}\n{domain.ToUpperInvariant()}"), ("Input.CreateUsers", "true"),
            ("YourPassword", TestData.Password));
        var edit = Oidc.PathOf(created.Headers.Location!);
        Assert.EndsWith("?done=created", edit);
        var page = await browser.Http.GetStringAsync(edit, Cancellation);

        var connection = Assert.Single(await ListAsync(tenant));
        Assert.Equal((ConnectionKind.Entra, "Contoso", $"https://login.microsoftonline.com/{directory}/v2.0", "an-app"),
            (connection.Kind, connection.Name, connection.Issuer, connection.ClientId));
        Assert.Equal((true, false, false, false), (connection.CreateUsers, connection.Required, connection.TrustsSecondFactor, connection.Enabled));
        Assert.Equal([domain], connection.Domains);
        Assert.Contains($"https://localhost{tenant.Url($"connect/upstream/{connection.Id}/callback")}", page);
        Assert.DoesNotContain(secret, page);

        var save = edit.Split('?')[0];
        var changed = await browser.SubmitFormAsync(save,
            ("Input.Name", "Fabrikam"), ("Input.ClientId", "an-app"), ("Input.Domains", $"{domain}\nother.{domain}"),
            ("Input.Required", "true"), ("Input.Enabled", "true"), ("YourPassword", TestData.Password));
        Assert.Equal($"{save}?done=saved", Oidc.PathOf(changed.Headers.Location!));
        connection = Assert.Single(await ListAsync(tenant));
        Assert.Equal(("Fabrikam", false, true, true, 2), (connection.Name, connection.CreateUsers, connection.Required, connection.Enabled, connection.Domains.Count));
        // An empty field keeps the secret.
        Assert.Equal(secret, await factory.UseAsync<IConnectionStore, string?>(tenant, store => store.FindSecretAsync(connection.Id, Cancellation)));

        var deleted = await browser.SubmitFormAsync(tenant.Url($"Auth/Admin/Connections/Delete/{connection.Id}"), ("YourPassword", TestData.Password));
        Assert.Equal(tenant.Url("Auth/Admin/Connections?done=deleted"), Oidc.PathOf(deleted.Headers.Location!));
        Assert.Empty(await ListAsync(tenant));
        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.Connection(connection.Id));
        Assert.Equal(3, events.Count);
        Assert.All(events, e => Assert.Equal(administrator.Id.ToString(), e.ActorId));
        var updated = AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.ConnectionUpdated));
        Assert.Equal("name domains create_users required enabled", updated["fields"]);
        Assert.Equal(("false", "true", "true"), (updated["create_users"], updated["required"], updated["enabled"]));
        Assert.All(events, e => Assert.DoesNotContain(domain, e.Data ?? ""));
        Assert.False(factory.Logs.Contains(secret));
    }

    [Fact]
    public async Task Each_change_to_a_connection_asks_for_one_s_own_password()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectAsync(tenant);
        var (create, edit, delete) = (
            tenant.Url("Auth/Admin/Connections/Create"), tenant.Url($"Auth/Admin/Connections/Edit/{connection.Id}"), tenant.Url($"Auth/Admin/Connections/Delete/{connection.Id}"));
        (string, string)[] fields =
        [
            ("Input.Kind", "Oidc"), ("Input.Issuer", "https://idp.example.test"), ("Input.Name", "Theirs"), ("Input.ClientId", "app"),
            ("ClientSecret", "a secret"), ("Input.Domains", $"{TestData.Unique("d")}.example.test"),
        ];

        foreach (var page in new[] { create, edit, delete })
        {
            Assert.Contains(AsksPassword, await ReadAsync(await browser.SubmitFormAsync(page, fields)));
            var wrong = await ReadAsync(await browser.SubmitFormAsync(page, [.. fields, ("YourPassword", "not my password at all")]));
            Assert.Contains("That isn&#x27;t your password", wrong);
            Assert.DoesNotContain("not my password at all", wrong);
        }

        Assert.Equal(connection.Name, Assert.Single(await ListAsync(tenant)).Name);
        var refusals = (await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(administrator.Id)))
            .Where(e => e.Action == AuditActions.UserReauthenticationFailed).Select(e => AuditService.DataOf(e)["action"]);
        Assert.Equal(["connection_create", "connection_delete", "connection_update"], refusals.Order());
    }

    [Fact]
    public async Task An_administrator_with_an_authenticator_app_types_a_code_too()
    {
        var tenant = await factory.CreateTenantAsync();
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, administrator.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(tenant, administrator.Email!, Totp.Code(authenticator.Key, 1));
        var connection = await factory.ConnectAsync(tenant);
        var delete = tenant.Url($"Auth/Admin/Connections/Delete/{connection.Id}");

        Assert.Contains("Type a code from your authenticator app", await ReadAsync(await browser.SubmitFormAsync(delete, ("YourPassword", TestData.Password))));
        Assert.Single(await ListAsync(tenant));
        await browser.SubmitFormAsync(delete, ("YourPassword", TestData.Password), ("YourCode", authenticator.RecoveryCodes[0]));

        Assert.Empty(await ListAsync(tenant));
    }

    [Fact]
    public async Task A_connection_that_is_not_right_is_refused_with_the_reason_and_the_secret_is_never_sent_back()
    {
        var (browser, tenant, _) = await SignInAsAdministratorAsync();
        using var __ = browser;
        var taken = await factory.ConnectAsync(tenant);
        var secret = TestData.Unique("secret");
        async Task<string> TryAsync(string kind, string directory, string issuer, string domains) => await ReadAsync(await browser.SubmitFormAsync(
            tenant.Url("Auth/Admin/Connections/Create"),
            ("Input.Kind", kind), ("Input.DirectoryId", directory), ("Input.Issuer", issuer), ("Input.Name", "Contoso"), ("Input.ClientId", "app"),
            ("ClientSecret", secret), ("Input.Domains", domains), ("YourPassword", TestData.Password)));

        var pages = new Dictionary<string, string>
        {
            ["The directory (tenant) id is the GUID"] = await TryAsync("Entra", "common", "", "contoso.test"),
            ["Choose Google for this provider"] = await TryAsync("Oidc", "", "https://accounts.google.com", "contoso.test"),
            ["The issuer is an https address"] = await TryAsync("Oidc", "", "http://idp.example.test", "contoso.test"),
            ["At least one email domain is required"] = await TryAsync("Google", "", "", ""),
            ["Another connection has one of these domains."] = await TryAsync("Google", "", "", taken.Domain),
        };

        Assert.All(pages, page => Assert.Contains(page.Key, page.Value));
        Assert.All(pages.Values, page => Assert.DoesNotContain(secret, page));
        Assert.Single(await ListAsync(tenant));
    }

    [Fact]
    public async Task The_console_shows_and_changes_the_tenant_s_own_connections_to_administrators_alone()
    {
        var (browser, tenant, _) = await SignInAsAdministratorAsync();
        using var __ = browser;
        var elsewhere = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var own = await factory.ConnectAsync(tenant);
        using var user = factory.CreateBrowser();
        var signedIn = await factory.CreateUserAsync(tenant, email: own.NewEmail());
        await user.SignInWithProviderAsync(own, own.Person(signedIn.Email!, null));

        var list = await browser.Http.GetStringAsync(tenant.Url("Auth/Admin/Connections"), Cancellation);
        Assert.Contains(own.Name, list);
        Assert.DoesNotContain(elsewhere.Name, list);
        foreach (var page in new[] { "Edit", "Delete" })
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(tenant.Url($"Auth/Admin/Connections/{page}/{elsewhere.Id}"))).StatusCode);
        foreach (var page in new[] { "", "/Create", $"/Edit/{own.Id}", $"/Delete/{own.Id}" })
            Assert.StartsWith(tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf((await user.GetAsync(tenant.Url($"Auth/Admin/Connections{page}"))).Headers.Location!));
    }

    [Fact]
    public async Task Deleting_a_connection_keeps_its_users_who_set_a_password_to_come_back()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { CreateUsers = true });
        var email = connection.NewEmail();
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, connection.Person(email, null));
        var user = (await factory.UserWithEmailAsync(connection.Tenant, email))!;

        await factory.UseAsync<ConnectionService, bool>(connection.Tenant, async connections => (await connections.DeleteAsync(connection.Id, Cancellation)).Succeeded);

        var kept = (await factory.StoredUserAsync(connection.Tenant, user.Id))!;
        Assert.Equal((false, UserStatus.Invited), (kept.HasExternalLogin, kept.Status));
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
        using var later = factory.CreateBrowser();
        await later.SubmitFormAsync(connection.Tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", email));
        var link = TestData.LinkIn(await factory.Emails.WaitForAsync(email));
        const string chosen = "a brand new phrase of mine";
        await later.SubmitFormAsync(link, ("Input.Password", chosen), ("Input.ConfirmPassword", chosen));
        await later.SignInAsync(connection.Tenant, email, chosen);
        var deleted = Assert.Single(await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.Connection(connection.Id)), e => e.Action == AuditActions.ConnectionDeleted);
        Assert.Equal("1", AuditService.DataOf(deleted)["links"]);
    }

    [Fact]
    public async Task An_administrator_removes_a_user_s_link_which_ends_their_sessions_and_refresh_tokens()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var connection = await factory.ConnectAsync(tenant);
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        using var theirs = factory.CreateBrowser();
        await theirs.SignInWithProviderAsync(connection, connection.Person(user.Email!, null));
        var pkce = Pkce.Create();
        var tokens = await Oidc.RedeemCodeAsync(theirs.Http, client,
            Oidc.CodeFrom(await theirs.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client), pkce);
        var edit = tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");
        Assert.Contains(connection.Name, await browser.Http.GetStringAsync(edit, Cancellation));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(tenant, user.Id));

        var response = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveExternalLogin", ("loginId", link.Id.ToString()));

        Assert.Equal($"{edit}?done=external_login_removed", Oidc.PathOf(response.Headers.Location!));
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, user.Id));
        Assert.Equal(0, await factory.SessionCountAsync(tenant, user.Id));
        var refused = await Oidc.PostTokenRequestAsync(theirs.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
        var removed = Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserExternalLoginRemoved);
        Assert.Equal((administrator.Id.ToString(), connection.Id.ToString()), (removed.ActorId, AuditService.DataOf(removed)["connection_id"]));
    }

    [Fact]
    public async Task Another_user_s_link_is_not_removed_from_this_user_s_page()
    {
        var (browser, tenant, _) = await SignInAsAdministratorAsync();
        using var __ = browser;
        var connection = await factory.ConnectAsync(tenant);
        var (one, two) = (await factory.CreateUserAsync(tenant, email: connection.NewEmail()), await factory.CreateUserAsync(tenant));
        using var theirs = factory.CreateBrowser();
        await theirs.SignInWithProviderAsync(connection, connection.Person(one.Email!, null));
        var edit = tenant.Url($"Auth/Admin/Users/Edit/{two.Id}");

        await browser.PostWithTokenFromAsync(
            edit, $"{edit}?handler=RemoveExternalLogin", ("loginId", Assert.Single(await factory.ExternalLoginsOfAsync(tenant, one.Id)).Id.ToString()));

        Assert.Single(await factory.ExternalLoginsOfAsync(tenant, one.Id));
        Assert.Equal(1, await factory.SessionCountAsync(tenant, one.Id));
    }

    [Fact]
    public async Task An_administrator_links_and_unlinks_their_own_account_with_their_password()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectAsync(tenant);
        var page = tenant.Url("Auth/Account/ExternalLogins");
        var add = tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}");
        Assert.Contains(add, await browser.Http.GetStringAsync(page, Cancellation));
        // Any account of theirs there, whatever its address.
        var person = connection.Person("the.boss@elsewhere.example.test", null);

        Assert.Equal(HttpStatusCode.OK, (await browser.SubmitFormAsync(add, ("Password", "not my password at all"))).StatusCode);
        var there = Upstream.ProviderIn(await browser.SubmitFormAsync(add, ("Password", TestData.Password)), connection);
        Assert.Contains("prompt=login", there.Query);
        var back = await browser.GetAsync(connection.Provider.SignIn(there, person));

        Assert.Equal($"{page}?done=added", Oidc.PathOf(back.Headers.Location!));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));
        Assert.Single(factory.Emails.SentTo(administrator.Email!));
        using var another = factory.CreateBrowser();
        await another.SignInWithProviderAsync(connection, person);

        // Removing it: this browser stays, the other one goes.
        var remove = tenant.Url($"Auth/Account/ExternalLoginRemove/{link.Id}");
        Assert.Equal($"{page}?done=removed", Oidc.PathOf((await browser.SubmitFormAsync(remove, ("Password", TestData.Password))).Headers.Location!));
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(page)).StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await another.GetAsync(page)).StatusCode);
        await another.AssertNotSignedInAsync(connection, await another.UseProviderAsync(connection, person), Upstream.Refused);
    }

    [Fact]
    public async Task Linking_ends_in_the_session_that_began_it_or_not_at_all()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectAsync(tenant);
        var add = tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}");
        var person = connection.Person(administrator.Email!, null);
        var first = connection.Provider.SignIn(Upstream.ProviderIn(await browser.SubmitFormAsync(add, ("Password", TestData.Password)), connection), person);

        // Signed out and in again meanwhile, in the same browser: another session.
        await browser.SubmitFormAsync(tenant.Url("Auth/Account/Login"), ("Input.Email", administrator.Email!), ("Input.Password", TestData.Password));
        await browser.SubmitFormAsync(tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", administrator.Email!), ("Input.Password", TestData.Password));
        var response = await browser.GetAsync(first);

        Assert.Contains("problem=provider_refused", Oidc.PathOf(response.Headers.Location!));
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));
    }

    [Fact]
    public async Task An_account_at_the_provider_is_linked_to_one_user_alone()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectAsync(tenant);
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        using var theirs = factory.CreateBrowser();
        await theirs.SignInWithProviderAsync(connection, person);

        var there = Upstream.ProviderIn(
            await browser.SubmitFormAsync(tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}"), ("Password", TestData.Password)), connection);
        var response = await browser.GetAsync(connection.Provider.SignIn(there, person));

        Assert.Equal(tenant.Url("Auth/Account/ExternalLogins?problem=already_linked"), Oidc.PathOf(response.Headers.Location!));
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));
    }

    [Fact]
    public async Task Other_users_see_their_links_and_change_none()
    {
        var tenant = await factory.CreateTenantAsync();
        var (connection, second) = (await factory.ConnectAsync(tenant), await factory.ConnectAsync(tenant));
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, connection.Person(user.Email!, null));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(tenant, user.Id));

        var page = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/ExternalLogins"), Cancellation);

        Assert.Contains(connection.Name, page);
        Assert.DoesNotContain("ExternalLoginAdd", page);
        Assert.DoesNotContain("ExternalLoginRemove", page);
        foreach (var refused in new[] { $"ExternalLoginAdd/{second.Id}", $"ExternalLoginRemove/{link.Id}" })
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(tenant.Url($"Auth/Account/{refused}"))).StatusCode);
    }

    [Fact]
    public async Task Removing_another_administrator_s_link_asks_for_one_s_own_password_and_one_s_own_stays_on_the_account_page()
    {
        var (browser, tenant, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var connection = await factory.ConnectAsync(tenant);
        var other = await factory.CreateUserAsync(tenant, isAdministrator: true);
        foreach (var linked in new[] { administrator, other })
            await factory.UseAsync<ExternalLoginService, ExternalLoginAddition>(tenant, async logins =>
            {
                var user = (await factory.StoredUserAsync(tenant, linked.Id))!;
                return await logins.LinkOwnAsync(user, (await ListAsync(tenant)).Single(), TestData.Unique("subject"), user.SecurityStamp!);
            });
        var (theirs, own) = (await factory.ExternalLoginsOfAsync(tenant, other.Id), await factory.ExternalLoginsOfAsync(tenant, administrator.Id));

        var edit = tenant.Url($"Auth/Admin/Users/Edit/{other.Id}");
        var without = await ReadAsync(await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveExternalLogin", ("loginId", theirs[0].Id.ToString())));
        Assert.Contains("this action on another administrator asks for it", without);
        await browser.PostWithTokenFromAsync(
            edit, $"{edit}?handler=RemoveExternalLogin", ("loginId", theirs[0].Id.ToString()), ("YourPassword", TestData.Password));
        var self = tenant.Url($"Auth/Admin/Users/Edit/{administrator.Id}");
        await browser.PostWithTokenFromAsync(self, $"{self}?handler=RemoveExternalLogin", ("loginId", own[0].Id.ToString()));

        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, other.Id));
        Assert.Single(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));
    }

    [Fact]
    public async Task Erasing_a_user_deletes_their_links_and_frees_the_account_at_the_provider()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { CreateUsers = true });
        var person = connection.Person(connection.NewEmail(), null);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, person);
        var user = (await factory.UserWithEmailAsync(connection.Tenant, (string)person.Claims["email"]))!;

        await factory.UseAsync<UserAdminService, bool>(connection.Tenant, async users => await users.EraseAsync((await users.FindAsync(user.Id))!, Cancellation));

        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        Assert.False(await factory.UseAsync<AuthServerDbContext, bool>(connection.Tenant, db =>
            db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter]).Where(stored => stored.Id == user.Id).Select(stored => stored.HasExternalLogin).SingleAsync(Cancellation)));
        await browser.SignInWithProviderAsync(connection, person);
        Assert.NotEqual(user.Id, (await factory.UserWithEmailAsync(connection.Tenant, (string)person.Claims["email"]))!.Id);
    }

    private Task<IReadOnlyList<ConnectionDetails>> ListAsync(TestTenant tenant) =>
        factory.UseAsync<ConnectionService, IReadOnlyList<ConnectionDetails>>(tenant, connections => connections.ListAsync(Cancellation));

    private async Task<(TestBrowser Browser, TestTenant Tenant, User Administrator)> SignInAsAdministratorAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return (browser, tenant, administrator);
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
