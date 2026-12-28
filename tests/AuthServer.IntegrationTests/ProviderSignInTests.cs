using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0030: which user a provider's answer signs in. By the link when there's one, else by an address that the connection has and the
/// provider vouches for, else a new user if the connection creates them. An administrator is never linked by their address.
/// </summary>
public sealed class ProviderSignInTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Someone_with_an_address_of_the_connection_is_linked_and_signed_in_to_the_app_they_came_from()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var connection = await factory.ConnectAsync(tenant);
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        var pkce = Pkce.Create();
        using var browser = factory.CreateBrowser();
        var login = Oidc.PathOf((await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid email", pkce))).Headers.Location!);

        var back = await browser.UseProviderAsync(connection, person, login);
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.PathOf(back.Headers.Location!)), client);
        var idToken = await Oidc.ValidateAsync(
            browser.Http, tenant, (await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce)).IdentityToken!, client.ClientId);

        Assert.Equal(user.Id.ToString(), idToken.Subject);
        Assert.Equal(["fed"], idToken.GetPayloadValue<string[]>("amr"));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(tenant, user.Id));
        Assert.Equal((connection.Id, (string)person.Claims["sub"]), (link.ConnectionId, link.Subject));
        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));
        var added = Assert.Single(events, e => e.Action == AuditActions.UserExternalLoginAdded);
        Assert.Equal((user.Id.ToString(), connection.Id.ToString()), (added.ActorId, AuditService.DataOf(added)["connection_id"]));
        var signedIn = Assert.Single(events, e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal(("fed", connection.Id.ToString()), (AuditService.DataOf(signedIn)["amr"], AuditService.DataOf(signedIn)["connection_id"]));
        Assert.DoesNotContain(events, e => e.Data?.Contains((string)person.Claims["sub"], StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task A_user_who_could_sign_in_already_is_told_by_email_and_keeps_their_password()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();

        await browser.SignInWithProviderAsync(connection, connection.Person(user.Email!, null));

        var notice = Assert.Single(factory.Emails.SentTo(user.Email!));
        Assert.Equal("Your account can now be signed in to through another provider", notice.Subject);
        Assert.DoesNotContain("http", notice.TextBody);
        using var later = factory.CreateBrowser();
        var password = await later.SubmitFormAsync(
            connection.Tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(HttpStatusCode.Redirect, password.StatusCode);
    }

    [Fact]
    public async Task Once_linked_the_provider_s_id_for_them_is_enough_whatever_it_says_of_their_address()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        using var first = factory.CreateBrowser();
        await first.SignInWithProviderAsync(connection, person);
        using var second = factory.CreateBrowser();

        await second.SignInWithProviderAsync(connection, new(new() { ["sub"] = person.Claims["sub"], ["name"] = "Grace Hopper", ["email"] = "elsewhere@example.org" }));

        var stored = (await factory.StoredUserAsync(connection.Tenant, user.Id))!;
        Assert.Equal((user.Email, "Ada", "Lovelace"), (stored.Email, stored.FirstName, stored.LastName));
        Assert.NotNull(Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).LastUsedAt);
        Assert.Single(factory.Emails.SentTo(user.Email!));
    }

    [Fact]
    public async Task An_address_outside_the_connection_s_domains_links_no_one()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { CreateUsers = true });
        var elsewhere = await factory.CreateUserAsync(connection.Tenant);
        var subdomain = await factory.CreateUserAsync(connection.Tenant, email: $"{TestData.Unique("user")}@mail.{connection.Domain}");

        foreach (var user in new[] { elsewhere, subdomain })
        {
            using var browser = factory.CreateBrowser();
            var response = await browser.UseProviderAsync(connection, connection.Person(user.Email!, null));

            await browser.AssertNotSignedInAsync(connection, response, Upstream.Refused);
            Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        }

        var failures = await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal(2, failures.Count);
        Assert.All(failures, failure =>
        {
            Assert.Equal((AuditReasons.EmailNotTrusted, AuditActorTypes.Anonymous), (failure.Reason, failure.ActorType));
            Assert.Equal(connection.Id.ToString(), AuditService.DataOf(failure)["connection_id"]);
        });
    }

    [Theory]
    [InlineData(ConnectionKind.Oidc, "email_verified", false)]
    [InlineData(ConnectionKind.Oidc, "email_verified", null)]
    [InlineData(ConnectionKind.Google, "email_verified", false)]
    [InlineData(ConnectionKind.Google, "hd", null)]
    [InlineData(ConnectionKind.Google, "hd", "other.example.test")]
    [InlineData(ConnectionKind.Entra, "xms_edov", false)]
    [InlineData(ConnectionKind.Entra, "xms_edov", "0")]
    [InlineData(ConnectionKind.Entra, "email", null)]
    public async Task An_address_the_provider_does_not_vouch_for_links_no_one(ConnectionKind kind, string claim, object? value)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), kind);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        if (value is null)
            person.Claims.Remove(claim);
        else
            person.Claims[claim] = value;
        using var browser = factory.CreateBrowser();

        var response = await browser.UseProviderAsync(connection, person);

        await browser.AssertNotSignedInAsync(connection, response, Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
    }

    [Theory]
    [InlineData(ConnectionKind.Entra)]
    [InlineData(ConnectionKind.Google)]
    public async Task Each_kind_of_provider_signs_in_by_its_own_id_for_the_person(ConnectionKind kind)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), kind);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var subject = TestData.Unique("person");
        using var first = factory.CreateBrowser();
        using var second = factory.CreateBrowser();

        await first.SignInWithProviderAsync(connection, connection.Person(user.Email!, subject));
        // Entra's "sub" is another one here, as after the customer registered the app again.
        await second.SignInWithProviderAsync(connection, connection.Person(connection.NewEmail("renamed"), subject));

        Assert.Equal(subject, Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).Subject);
        Assert.Equal(2, await factory.SessionCountAsync(connection.Tenant, user.Id));
    }

    [Fact]
    public async Task An_address_given_to_someone_else_at_the_provider_does_not_open_the_account_it_had()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var owner = factory.CreateBrowser();
        await owner.SignInWithProviderAsync(connection, connection.Person(user.Email!, null));
        using var newcomer = factory.CreateBrowser();

        var response = await newcomer.UseProviderAsync(connection, connection.Person(user.Email!, null));

        await newcomer.AssertNotSignedInAsync(connection, response, Upstream.Refused);
        Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
    }

    [Fact]
    public async Task An_invited_user_becomes_active_and_their_invitation_stops_working()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        using var administrator = await SignInAsAdministratorAsync(connection.Tenant);
        var email = connection.NewEmail();
        await administrator.SubmitFormAsync(connection.Tenant.Url("Auth/Admin/Users/Invite"), ("Input.Email", email));
        var invitation = factory.LinkSentTo(email);
        using var browser = factory.CreateBrowser();

        await browser.SignInWithProviderAsync(connection, connection.Person(email, null));

        var user = (await factory.UserWithEmailAsync(connection.Tenant, email))!;
        Assert.Equal((UserStatus.Active, true, null), (user.Status, user.EmailConfirmed, user.PasswordHash));
        using var later = factory.CreateBrowser();
        Assert.Contains("This link is invalid or has expired.", await (await later.GetAsync(invitation)).Content.ReadAsStringAsync(Cancellation));
        // They had no way in before: nothing to be told of. The invitation is the one email.
        Assert.Single(factory.Emails.SentTo(email));
    }

    [Fact]
    public async Task Nothing_set_before_the_address_was_proven_stays_a_way_in()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var passkey = await factory.AddPasskeyAsync(connection.Tenant, user.Id);
        await factory.SetUpAuthenticatorAsync(connection.Tenant, user.Id);
        await factory.UseAsync<AuthServerDbContext, int>(connection.Tenant, db =>
            db.Users.Where(stored => stored.Id == user.Id).ExecuteUpdateAsync(set => set.SetProperty(stored => stored.EmailConfirmed, false), Cancellation));
        using var owner = factory.CreateBrowser();

        await owner.SignInWithProviderAsync(connection, connection.Person(user.Email!, null));

        var linked = (await factory.StoredUserAsync(connection.Tenant, user.Id))!;
        Assert.Equal((true, null, false), (linked.EmailConfirmed, linked.PasswordHash, linked.TwoFactorEnabled));
        Assert.Empty(await factory.PasskeysOfAsync(connection.Tenant, user.Id));
        using var squatter = factory.CreateBrowser();
        await Limits.AssertRefusedPasswordAsync(await squatter.SubmitFormAsync(
            connection.Tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password)));
        Assert.Contains(Passkeys.Refused, await (await squatter.UsePasskeyAsync(connection.Tenant, passkey)).Content.ReadAsStringAsync(Cancellation));
        var events = (await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(user.Id))).Select(e => e.Action).ToList();
        Assert.Contains(AuditActions.UserEmailVerified, events);
        Assert.Contains(AuditActions.UserMfaRemoved, events);
        Assert.Contains(AuditActions.UserPasskeyRemoved, events);
    }

    // An account given to someone else: its new address is proven by their provider, and the one before them must not come back.
    [Fact]
    public async Task A_link_from_before_the_new_address_was_proven_is_no_way_in_either()
    {
        var before = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var after = await factory.ConnectAsync(before.Tenant);
        var user = await factory.CreateUserAsync(before.Tenant, email: before.NewEmail());
        var first = before.Person(user.Email!, null);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(before, first);
        var newEmail = after.NewEmail();
        await factory.UseAsync<UserAdminService, bool>(before.Tenant, async users =>
            (await users.UpdateAsync((await users.FindAsync(user.Id))!, new UserChanges(Email: newEmail), Cancellation)).Succeeded);
        using var owner = factory.CreateBrowser();

        await owner.SignInWithProviderAsync(after, after.Person(newEmail, null));

        Assert.Equal(after.Id, Assert.Single(await factory.ExternalLoginsOfAsync(before.Tenant, user.Id)).ConnectionId);
        await browser.AssertNotSignedInAsync(before, await browser.UseProviderAsync(before, first), "no_account");
        Assert.Equal(1, await factory.SessionCountAsync(before.Tenant, user.Id));
        var removed = Assert.Single(
            await factory.AuditEventsAboutAsync(before.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserExternalLoginRemoved);
        Assert.Equal(before.Id.ToString(), AuditService.DataOf(removed)["connection_id"]);
    }

    // Their domain moved to a connection that is the only way in for it: a link to the one before is another way.
    [Fact]
    public async Task A_link_to_another_provider_signs_no_one_in_where_their_own_is_required()
    {
        var before = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(before.Tenant, email: before.NewEmail());
        var person = before.Person(user.Email!, null);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(before, person);
        await factory.ChangeConnectionAsync(before, new ConnectionChanges(Domains: [$"{TestData.Unique("d")}.example.test"]));
        var required = await factory.ConnectAsync(before.Tenant, change: input => input with { Domains = [before.Domain], Required = true });
        using var later = factory.CreateBrowser();

        await later.AssertNotSignedInAsync(before, await later.UseProviderAsync(before, person), Upstream.Refused);

        Assert.Equal(1, await factory.SessionCountAsync(before.Tenant, user.Id));
        var failure = Assert.Single(
            await factory.AuditEventsAboutAsync(before.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal((AuditReasons.ProviderRequired, before.Id.ToString()), (failure.Reason, AuditService.DataOf(failure)["connection_id"]));
        // The required one signs them in and links them. Once it's a choice again, so is the other.
        await later.SignInWithProviderAsync(required, required.Person(user.Email!, null));
        await factory.ChangeConnectionAsync(required, new ConnectionChanges(Required: false));
        using var last = factory.CreateBrowser();
        await last.SignInWithProviderAsync(before, person);
    }

    [Fact]
    public async Task An_administrator_s_link_to_another_provider_works_where_one_is_required()
    {
        var required = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { Required = true });
        var other = await factory.ConnectAsync(required.Tenant);
        var administrator = await factory.CreateUserAsync(required.Tenant, isAdministrator: true, email: required.NewEmail());
        var person = other.Person(administrator.Email!, null);
        await factory.UseAsync<IServiceProvider, bool>(required.Tenant, async services =>
        {
            var stored = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(administrator.Id.ToString()))!;
            var connection = (await services.GetRequiredService<ConnectionService>().FindAsync(other.Id, Cancellation))!;
            return await services.GetRequiredService<ExternalLoginService>().LinkOwnAsync(
                stored, connection, (string)person.Claims["sub"]!, stored.SecurityStamp!) is ExternalLoginAddition.Added;
        });
        using var browser = factory.CreateBrowser();

        await browser.SignInWithProviderAsync(other, person);
    }

    [Fact]
    public async Task An_administrator_is_never_linked_by_their_address()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var administrator = await factory.CreateUserAsync(connection.Tenant, isAdministrator: true, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();

        var response = await browser.UseProviderAsync(connection, connection.Person(administrator.Email!, null));

        await browser.AssertNotSignedInAsync(connection, response, Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, administrator.Id));
        var failure = Assert.Single(await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(administrator.Id)));
        Assert.Equal(AuditReasons.AdministratorNotLinked, failure.Reason);
        Assert.Empty(factory.Emails.SentTo(administrator.Email!));
    }

    [Fact]
    public async Task A_disabled_user_is_refused_linked_or_not()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var (linked, not) = (
            await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail()),
            await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail()));
        var person = connection.Person(linked.Email!, null);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, person);
        await factory.DisableAsync(connection.Tenant, linked.Id);
        await factory.DisableAsync(connection.Tenant, not.Id);

        foreach (var (user, answer) in new[] { (linked, person), (not, connection.Person(not.Email!, null)) })
        {
            using var another = factory.CreateBrowser();
            await another.AssertNotSignedInAsync(connection, await another.UseProviderAsync(connection, answer), Upstream.Refused);
            Assert.Equal(AuditReasons.Disabled, Assert.Single(
                await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserSignInFailed).Reason);
        }
    }

    [Fact]
    public async Task Someone_without_an_account_is_told_so_unless_the_connection_creates_users()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var person = connection.Person(connection.NewEmail(), null);
        person.Claims["given_name"] = "Grace";
        person.Claims["family_name"] = "Hopper";
        var email = (string)person.Claims["email"];
        using var browser = factory.CreateBrowser();

        var response = await browser.UseProviderAsync(connection, person);
        await browser.AssertNotSignedInAsync(connection, response, "no_account");
        Assert.Contains("There is no account for you here. Ask your administrator.",
            await browser.Http.GetStringAsync(Oidc.PathOf(response.Headers.Location!), Cancellation));
        Assert.Null(await factory.UserWithEmailAsync(connection.Tenant, email));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(CreateUsers: true));
        await browser.SignInWithProviderAsync(connection, person);

        var created = (await factory.UserWithEmailAsync(connection.Tenant, email))!;
        Assert.Equal(("Grace", "Hopper", true, null, UserStatus.Active, false),
            (created.FirstName, created.LastName, created.EmailConfirmed, created.PasswordHash, created.Status, created.IsAdministrator));
        Assert.Empty(factory.Emails.SentTo(email));
        var recorded = Assert.Single(await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(created.Id)), e => e.Action == AuditActions.UserCreated);
        Assert.Equal((AuditActorTypes.User, created.Id.ToString()), (recorded.ActorType, recorded.ActorId));
    }

    [Fact]
    public async Task Two_browsers_of_one_new_person_make_one_user()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { CreateUsers = true });
        var person = connection.Person(connection.NewEmail(), null);
        var browsers = Enumerable.Range(0, 5).Select(_ => factory.CreateBrowser()).ToList();
        var callbacks = new List<string>();
        foreach (var browser in browsers)
            callbacks.Add(connection.Provider.SignIn(await browser.GoToProviderAsync(connection), person));

        var responses = await Task.WhenAll(browsers.Zip(callbacks, (browser, callback) => browser.GetAsync(callback)));

        Assert.All(responses, response => Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!)));
        var user = (await factory.UserWithEmailAsync(connection.Tenant, (string)person.Claims["email"]))!;
        Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        Assert.Equal(5, await factory.SessionCountAsync(connection.Tenant, user.Id));
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task A_linked_user_whose_new_address_is_unverified_gets_a_link_to_confirm_it()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, person);
        var renamed = $"{TestData.Unique("renamed")}@example.test";
        await factory.UseAsync<UserAdminService, bool>(connection.Tenant, async users =>
            (await users.UpdateAsync((await users.FindAsync(user.Id))!, new UserChanges(Email: renamed), Cancellation)).Succeeded);

        var response = await browser.UseProviderAsync(connection, person);

        await browser.AssertNotSignedInAsync(connection, response, "confirmation_sent");
        using var confirming = factory.CreateBrowser();
        await confirming.SubmitFormAsync(factory.LinkSentTo(renamed));
        await browser.SignInWithProviderAsync(connection, person);
    }

    [Fact]
    public async Task One_tenant_s_connection_never_signs_in_another_tenant_s_users()
    {
        var (one, two) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        var connection = await factory.ConnectAsync(one);
        // The same provider and the same domain, in both.
        var elsewhere = await factory.CreateConnectionAsync(two, new ConnectionInput(
            ConnectionKind.Oidc, "Same", "same-client", FakeProvider.ClientSecret, [connection.Domain], Issuer: connection.Provider.Issuer));
        var email = connection.NewEmail();
        var (userOfOne, userOfTwo) = (await factory.CreateUserAsync(one, email: email), await factory.CreateUserAsync(two, email: email));
        var person = connection.Person(email, null);
        using var browser = factory.CreateBrowser();

        await browser.SignInWithProviderAsync(connection, person);

        Assert.Single(await factory.ExternalLoginsOfAsync(one, userOfOne.Id));
        Assert.Empty(await factory.ExternalLoginsOfAsync(two, userOfTwo.Id));
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(two.Url("Auth"))).StatusCode);
        // The other tenant's connection isn't there under this one's URL.
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(one.Url($"connect/upstream/{elsewhere.Id}/callback?code=a&state=b"))).StatusCode);
        Assert.DoesNotContain(elsewhere.Id.ToString(), await browser.Http.GetStringAsync(one.Url("Auth/Account/Login"), Cancellation));
    }

    [Fact]
    public async Task Another_tenant_s_sign_in_can_be_the_provider()
    {
        var (customer, workplace) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        var redirect = new Uri("https://localhost" + customer.Url("connect/upstream/pending/callback"));
        var registered = await factory.CreateClientAsync(workplace, ClientType.Confidential);
        var domain = $"{TestData.Unique("d")}.example.test";
        var connection = await factory.CreateConnectionAsync(customer, new ConnectionInput(
            ConnectionKind.Oidc, "Workplace", registered.ClientId, registered.Secret!, [domain],
            Issuer: "https://localhost" + workplace.Url("").TrimEnd('/')));
        await factory.UseAsync<ClientService, bool>(workplace, async clients =>
        {
            var id = (await clients.ListAsync(Cancellation)).Single(client => client.ClientId == registered.ClientId).Id;
            return (await clients.UpdateAsync(id, new ClientUpdate(
                "Customer", [redirect.AbsoluteUri.Replace("pending", connection.Id.ToString(), StringComparison.Ordinal)], [], []), Cancellation)).Succeeded;
        });
        var email = $"{TestData.Unique("user")}@{domain}";
        var (here, there) = (await factory.CreateUserAsync(customer, email: email), await factory.CreateUserAsync(workplace, email: email));
        using var browser = factory.CreateBrowser();

        var start = await browser.TypeAddressAsync(customer, email);
        var login = await browser.GetAsync(Oidc.PathOf(start.Headers.Location!));
        var signedIn = await browser.SubmitFormAsync(Oidc.PathOf(login.Headers.Location!), ("Input.Email", email), ("Input.Password", TestData.Password));
        var authorized = await browser.GetAsync(Oidc.PathOf(signedIn.Headers.Location!));
        var back = await browser.GetAsync(Oidc.PathOf(authorized.Headers.Location!));

        Assert.Equal(customer.Url("Auth"), Oidc.PathOf(back.Headers.Location!));
        Assert.Equal(there.Id.ToString(), Assert.Single(await factory.ExternalLoginsOfAsync(customer, here.Id)).Subject);
    }

    private async Task<TestBrowser> SignInAsAdministratorAsync(TestTenant tenant)
    {
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        var response = await browser.SubmitFormAsync(
            tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", administrator.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        return browser;
    }
}
