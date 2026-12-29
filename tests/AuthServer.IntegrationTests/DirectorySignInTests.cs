using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0035: a password typed here that the tenant's directory checks. It goes to one place only, every refusal gets one answer, and who
/// the person is follows ADR-0030's rules.
/// </summary>
public sealed class DirectorySignInTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_address_of_the_connection_or_its_button_leads_to_a_form_for_the_directory_s_password()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var email = connection.NewEmail();
        using var browser = factory.CreateBrowser();
        var login = connection.Tenant.Url("Auth/Account/Login");

        var typed = await ReadAsync(await browser.TypeAddressAsync(connection.Tenant, email));
        var pressed = await ReadAsync(await browser.PostWithTokenFromAsync(login, login + "?handler=Continue", ("Connection", connection.Id.ToString())));
        var elsewhere = await ReadAsync(await browser.TypeAddressAsync(connection.Tenant, "ada@elsewhere.example.test"));

        foreach (var page in new[] { typed, pressed })
        {
            Assert.Contains($"Your {connection.Name} password", page);
            Assert.Contains("name=\"DirectoryPassword\"", page);
            Assert.DoesNotContain("name=\"Input.Password\"", page);
            Assert.DoesNotContain("ForgotPassword", page);
        }

        Assert.Contains($"value=\"{email}\"", typed);
        Assert.DoesNotContain("DirectoryPassword", elsewhere);
        Assert.Contains("name=\"Input.Password\"", elsewhere);
        // Nobody typed a password yet.
        Assert.Equal(0, directory.Connections);
    }

    [Fact]
    public async Task Someone_with_an_address_of_the_connection_is_linked_and_signed_in_to_the_app_they_came_from()
    {
        await using var directory = new FakeDirectory();
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var person = directory.Add(connection.NewEmail(), " their work password ");
        var user = await factory.CreateUserAsync(tenant, email: person.Mail[0]);
        var pkce = Pkce.Create();
        using var browser = factory.CreateBrowser();
        var login = Oidc.PathOf((await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid email", pkce))).Headers.Location!);

        var back = await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0].ToUpperInvariant(), person.Password, login);
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.PathOf(back.Headers.Location!)), client);
        var idToken = await Oidc.ValidateAsync(
            browser.Http, tenant, (await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce)).IdentityToken!, client.ClientId);

        Assert.Equal(user.Id.ToString(), idToken.Subject);
        Assert.Equal(["fed"], idToken.GetPayloadValue<string[]>("amr"));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(tenant, user.Id));
        Assert.Equal((connection.Id, person.Id.ToString()), (link.ConnectionId, link.Subject));
        // The service account, then the person, and nobody else: with the passwords as they are.
        Assert.Equal([(FakeDirectory.AccountName, FakeDirectory.AccountPassword), (person.Name, person.Password)], directory.Binds);
        Assert.Equal((1, 0), (directory.Connections, await factory.AttemptsAsync(connection, person)));

        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));
        var signedIn = AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.UserSignedIn));
        Assert.Equal(("fed", connection.Id.ToString()), (signedIn["amr"], signedIn["connection_id"]));
        Assert.DoesNotContain(events, e => e.Data?.Contains(person.Id.ToString(), StringComparison.Ordinal) == true || e.Data?.Contains("uid=", StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task A_password_goes_to_one_place_only()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        var user = await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();

        // The directory's, typed under "Use a password", stays here. It's wrong here.
        await Limits.AssertRefusedPasswordAsync(await browser.TypePasswordAsync(connection.Tenant, user.Email!, person.Password));
        Assert.Equal(0, directory.Connections);
        Assert.Equal(1, (await factory.StoredUserAsync(connection.Tenant, user.Id))!.AccessFailedCount);

        // The one here, typed for the directory, isn't tried here.
        await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, user.Email!, TestData.Password));
        Assert.Equal([TestData.Password], directory.PasswordsFor(person));
        Assert.Equal(1, (await factory.StoredUserAsync(connection.Tenant, user.Id))!.AccessFailedCount);
    }

    [Fact]
    public async Task Once_linked_the_directory_s_id_is_enough_whatever_it_says_of_their_address()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var before = FakeDirectory.Person(connection.NewEmail());
        var user = await factory.CreateUserAsync(connection.Tenant, email: before.Mail[0]);
        directory.Add(before);
        using var first = factory.CreateBrowser();
        await first.SignInWithDirectoryAsync(connection, before);
        await using var after = new FakeDirectory();
        factory.Allow(connection.Tenant, after);
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Ldap: new LdapChanges(Port: after.Port, AccountPassword: FakeDirectory.AccountPassword)));
        var renamed = after.Add(before with { Mail = [connection.NewEmail("renamed")] });
        // Someone else has the address now.
        var next = after.Add(before.Mail[0], "someone else's password");

        using var second = factory.CreateBrowser();
        await second.SignInWithDirectoryAsync(connection, renamed);
        using var third = factory.CreateBrowser();
        var refused = await third.TypeDirectoryPasswordAsync(connection, next.Mail[0], next.Password);

        await third.AssertDirectoryRefusedAsync(connection, refused, "That account couldn't sign you in here.");
        Assert.Equal(user.Email, (await factory.StoredUserAsync(connection.Tenant, user.Id))!.Email);
        Assert.Equal(before.Id.ToString(), Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).Subject);
    }

    [Fact]
    public async Task Every_refusal_gets_one_answer_and_as_many_calls_and_its_event_says_why()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var ada = connection.NewPerson();
        var twice = directory.Add(connection.NewPerson().Mail[0]);
        var noId = directory.Add(FakeDirectory.Person(connection.NewEmail()) with { NoId = true });
        var stopped = connection.NewPerson();
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Ldap: new LdapChanges(MaxWrongPasswords: 1)));
        using var browser = factory.CreateBrowser();
        await browser.TypeDirectoryPasswordAsync(connection, stopped.Mail[0], "wrong");
        DirectoryPerson Refusing(string reason) => directory.Add(FakeDirectory.Person(connection.NewEmail()) with { RefusedWith = $"error, data {reason}, v3839" });

        var pages = new List<string>();
        foreach (var (address, password, error) in new[]
        {
            (ada.Mail[0], "wrong", "wrong_password"), (connection.NewEmail("nobody"), "wrong", "not_found"), (twice.Mail[0], twice.Password, "not_found"),
            (noId.Mail[0], noId.Password, "not_found"), (stopped.Mail[0], stopped.Password, "too_many_wrong"), (Refusing("533").Mail[0], "x", "disabled"),
            (Refusing("532").Mail[0], "x", "password_expired"), (Refusing("775").Mail[0], "x", "locked_out"),
        })
        {
            var binds = directory.Binds.Count;

            var response = await browser.TypeDirectoryPasswordAsync(connection, address, password);

            await browser.AssertDirectoryRefusedAsync(connection, response);
            pages.Add(Neutral(await ReadAsync(response), address));
            // The service account and one more, whoever it was for.
            Assert.Equal(binds + 2, directory.Binds.Count);
            var refusal = (await FailuresAsync(connection))[^1];
            Assert.Equal((AuditReasons.ProviderRefused, null), (refusal.Reason, refusal.SubjectId));
            Assert.Equal(new Dictionary<string, string> { ["connection_id"] = connection.Id.ToString(), ["error"] = error }, AuditService.DataOf(refusal));
        }

        Assert.Single(pages.Distinct());
        // Whoever isn't there, or can't be tried, has nothing of what was typed sent about them.
        Assert.Empty(directory.PasswordsFor(twice));
        Assert.Empty(directory.PasswordsFor(noId));
        Assert.Equal(["wrong"], directory.PasswordsFor(stopped));
        Assert.Equal(2, directory.Binds.Count(bind => bind.Password == "wrong"));
    }

    [Theory]
    [InlineData("ada@fabrikam.example.test")]
    [InlineData("ada@sub.{0}")]
    [InlineData("adá@{0}")]
    [InlineData("ada@fabrikam.example.test@{0}")]
    public async Task An_address_that_isn_t_the_connection_s_is_never_searched(string address)
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        address = address.Replace("{0}", connection.Domain, StringComparison.Ordinal);
        var person = directory.Add(address);
        using var browser = factory.CreateBrowser();

        var response = await browser.TypeDirectoryPasswordAsync(connection, address, person.Password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
        Assert.Equal(0, directory.Connections);
    }

    [Theory]
    [InlineData("", "their password")]
    [InlineData("not an address", "their password")]
    [InlineData("{0}", "")]
    [InlineData("{0}", "   ")]
    public async Task Nothing_is_sent_without_an_address_and_a_password(string address, string password)
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();

        var response = await browser.TypeDirectoryPasswordAsync(connection, address.Replace("{0}", person.Mail[0], StringComparison.Ordinal), password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("DirectoryPassword", await ReadAsync(response));
        Assert.Equal(0, directory.Connections);
        Assert.Empty(await FailuresAsync(connection));
    }

    [Fact]
    public async Task A_directory_that_can_t_be_called_says_so_whatever_the_address()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        using var browser = factory.CreateBrowser();

        foreach (var spoil in new Func<int, int, byte[], byte[]?>[]
        {
            // It hangs up: on the service account, on the search.
            (_, number, answer) => number == 1 ? null : answer,
            (_, number, answer) => number == 2 ? null : answer,
            // Its own words for "come back later".
            (_, number, answer) => number == 3 ? FakeDirectory.Result(number, 1, 51) : answer,
            (_, number, answer) => number == 3 ? FakeDirectory.Result(number, 1, 52) : answer,
            // The account can't search.
            (_, number, answer) => number == 2 ? FakeDirectory.Result(number, 5, 50) : answer,
        })
        {
            directory.Spoil = spoil;
            await AssertUnreachableAsync();
        }

        // The service account's password was changed there.
        directory.Spoil = null;
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Ldap: new LdapChanges(AccountPassword: "an old password")));
        await AssertUnreachableAsync();

        // It hangs up on the person's password, which it has by then (ADR-0036).
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Ldap: new LdapChanges(AccountPassword: FakeDirectory.AccountPassword)));
        directory.Spoil = (_, number, answer) => number == 3 ? null : answer;
        await AssertUnreachableAsync(counted: 1);

        async Task AssertUnreachableAsync(int counted = 0)
        {
            foreach (var address in new[] { person.Mail[0], connection.NewEmail("nobody") })
            {
                await browser.AssertDirectoryRefusedAsync(
                    connection, await browser.TypeDirectoryPasswordAsync(connection, address, person.Password), Ldap.Unreachable);
                Assert.Equal("unreachable", AuditService.DataOf((await FailuresAsync(connection))[^1])["error"]);
            }

            Assert.Equal(counted, await factory.AttemptsAsync(connection, person));
        }
    }

    [Fact]
    public async Task A_directory_that_the_operator_no_longer_allows_is_never_called()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        await using var strict = factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.PostConfigure<LdapSettings>(settings => settings.Allowed = [])));
        using var browser = AuthServerFactory.CreateBrowser(strict);

        await browser.AssertDirectoryRefusedAsync(
            connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password), Ldap.Unreachable);

        Assert.Equal(0, directory.Connections);
    }

    [Fact]
    public async Task Active_Directory_s_user_name_finds_someone_and_is_never_their_address()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var (mail, name) = (connection.NewEmail(), connection.NewEmail("upn"));
        var user = await factory.CreateUserAsync(connection.Tenant, email: mail);
        var victim = await factory.CreateUserAsync(connection.Tenant, email: name);
        var ada = directory.Add(FakeDirectory.Person(mail) with { UserPrincipalName = name });
        var noMail = directory.Add(FakeDirectory.Person(mail) with { Mail = [], UserPrincipalName = connection.NewEmail("nomail") });
        await factory.CreateUserAsync(connection.Tenant, email: noMail.UserPrincipalName);
        using var first = factory.CreateBrowser();
        using var second = factory.CreateBrowser();

        var signedIn = await first.TypeDirectoryPasswordAsync(connection, name, ada.Password);
        var refused = await second.TypeDirectoryPasswordAsync(connection, noMail.UserPrincipalName!, noMail.Password);

        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);
        Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, victim.Id));
        await second.AssertDirectoryRefusedAsync(connection, refused, "That account couldn't sign you in here.");
        Assert.Equal(AuditReasons.EmailNotTrusted, (await FailuresAsync(connection))[^1].Reason);
    }

    [Fact]
    public async Task Another_directory_has_its_own_id_and_no_user_name()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(
            await factory.CreateTenantAsync(), directory, input => input with { Ldap = input.Ldap! with { DirectoryType = LdapDirectoryType.Other } });
        var person = connection.NewPerson();
        var user = await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();

        await browser.SignInWithDirectoryAsync(connection, person);

        Assert.Equal(person.Id.ToString(), Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).Subject);
        var search = Assert.Single(directory.Searches);
        Assert.Equal((FakeDirectory.BaseDn, person.Mail[0]), (search.BaseDn, search.Value));
        Assert.Equal(["mail"], search.AnyOf);
        Assert.Equal(["entryUUID", "mail", "givenName", "sn"], search.Attributes);
    }

    [Fact]
    public async Task Someone_without_an_account_is_told_so_unless_the_connection_creates_users()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = directory.Add(FakeDirectory.Person(connection.NewEmail()) with { FirstName = "Grace", LastName = "Hopper" });
        using var browser = factory.CreateBrowser();

        await browser.AssertDirectoryRefusedAsync(
            connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password), "There is no account for you here.");
        Assert.Null(await factory.UserWithEmailAsync(connection.Tenant, person.Mail[0]));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(CreateUsers: true));
        await browser.SignInWithDirectoryAsync(connection, person);
        var user = (await factory.UserWithEmailAsync(connection.Tenant, person.Mail[0]))!;
        Assert.Equal(("Grace", "Hopper", true, null), (user.FirstName, user.LastName, user.EmailConfirmed, user.PasswordHash));
    }

    [Fact]
    public async Task Where_the_directory_is_required_only_its_password_opens_a_session()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory, input => input with { Required = true });
        var person = connection.NewPerson();
        var user = await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();

        await Limits.AssertRefusedPasswordAsync(await browser.SubmitFormAsync(
            connection.Tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password)));
        Assert.Equal(0, directory.Connections);
        Assert.Equal(AuditReasons.ProviderRequired, (await FailuresAsync(connection))[^1].Reason);

        await browser.SignInWithDirectoryAsync(connection, person);
    }

    [Fact]
    public async Task An_administrator_is_never_linked_by_address_and_links_their_own_account_with_both_passwords()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        var administrator = await factory.CreateUserAsync(connection.Tenant, isAdministrator: true, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();
        await browser.AssertDirectoryRefusedAsync(
            connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password), "That account couldn't sign you in here.");
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, administrator.Id));

        await browser.SignInAsync(connection.Tenant, administrator.Email!, TestData.Password);
        var page = connection.Tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}");
        var sent = directory.PasswordsFor(person).Count;
        // Theirs here comes first: with a wrong one, the directory isn't asked.
        await browser.SubmitFormAsync(page, ("Password", "wrong"), ("Address", person.Mail[0]), ("DirectoryPassword", person.Password));
        await browser.SubmitFormAsync(page, ("Password", TestData.Password), ("Address", person.Mail[0]), ("DirectoryPassword", ""));
        Assert.Equal(sent, directory.PasswordsFor(person).Count);
        var wrong = await browser.SubmitFormAsync(page, ("Password", TestData.Password), ("Address", person.Mail[0]), ("DirectoryPassword", "wrong"));
        Assert.Contains(Ldap.Refused, WebUtility.HtmlDecode(await ReadAsync(wrong)));
        Assert.Equal(1, await factory.AttemptsAsync(connection, person));
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, administrator.Id));

        var linked = await browser.SubmitFormAsync(page, ("Password", TestData.Password), ("Address", person.Mail[0]), ("DirectoryPassword", person.Password));

        Assert.Equal(connection.Tenant.Url("Auth/Account/ExternalLogins?done=added"), Oidc.PathOf(linked.Headers.Location!));
        Assert.Equal(person.Id.ToString(), Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, administrator.Id)).Subject);
        using var again = factory.CreateBrowser();
        await again.SignInWithDirectoryAsync(connection, person);
    }

    [Fact]
    public async Task AuthServer_asks_for_its_own_second_factor()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantRequiringMfaAsync(), directory);
        var person = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();

        var response = await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password);

        Assert.StartsWith(connection.Tenant.Url("Auth/Account/LoginCode"), Oidc.PathOf(response.Headers.Location!));
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
    }

    [Fact]
    public async Task An_app_that_asks_for_a_fresh_sign_in_gets_one()
    {
        await using var directory = new FakeDirectory();
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var connection = await factory.ConnectDirectoryAsync(tenant, directory);
        var person = connection.NewPerson();
        await factory.CreateUserAsync(tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithDirectoryAsync(connection, person);

        var login = Oidc.PathOf((await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create()) + "&prompt=login")).Headers.Location!);
        Assert.StartsWith(tenant.Url("Auth/Account/Login"), login);
        await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password, login);

        Assert.Equal(2, directory.PasswordsFor(person).Count);
    }

    [Fact]
    public async Task Only_a_local_address_is_gone_to_after_a_sign_in()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();

        var response = await browser.TypeDirectoryPasswordAsync(
            connection, person.Mail[0], person.Password, connection.Tenant.Url("Auth/Account/Login?ReturnUrl=https%3A%2F%2Fevil.example.test"));

        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task A_connection_that_is_off_or_of_another_kind_or_tenant_has_no_form()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        var other = await factory.ConnectAsync(connection.Tenant);
        var stranger = await factory.CreateTenantAsync();
        await factory.ConnectAsync(stranger);
        using var browser = factory.CreateBrowser();

        // Nor does it answer where the other kinds' providers do.
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(connection.Tenant.Url($"connect/upstream/{connection.Id}/callback?code=1&state=2"))).StatusCode);
        foreach (var wrong in new[] { connection with { Id = other.Id }, connection with { Tenant = stranger } })
            Assert.Equal(HttpStatusCode.OK, (await browser.TypeDirectoryPasswordAsync(wrong, person.Mail[0], person.Password)).StatusCode);
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Enabled: false));
        Assert.Equal(HttpStatusCode.OK, (await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password)).StatusCode);

        Assert.Equal(0, directory.Connections);
    }

    [Fact]
    public async Task A_linked_user_whose_new_address_is_unverified_gets_a_link_once_their_password_was_right()
    {
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(await factory.CreateTenantAsync(), directory);
        var person = connection.NewPerson();
        var user = await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithDirectoryAsync(connection, person);
        var renamed = $"{TestData.Unique("renamed")}@example.test";
        await factory.UseAsync<UserAdminService, bool>(connection.Tenant, async users =>
            (await users.UpdateAsync((await users.FindAsync(user.Id))!, new UserChanges(Email: renamed), Cancellation)).Succeeded);
        var sent = factory.Emails.SentTo(renamed).Count;

        await browser.AssertDirectoryRefusedAsync(connection, await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], "wrong"));
        Assert.Equal(sent, factory.Emails.SentTo(renamed).Count);
        var response = await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], person.Password);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal(sent + 1, factory.Emails.SentTo(renamed).Count);
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
        using var confirming = factory.CreateBrowser();
        await confirming.SubmitFormAsync(factory.LinkSentTo(renamed));
        await browser.SignInWithDirectoryAsync(connection, person);
    }

    [Fact]
    public async Task At_trace_level_no_password_address_or_word_of_the_directory_reaches_the_logs()
    {
        await using var traced = factory.WithTraceLogging("Microsoft.AspNetCore");
        await using var directory = new FakeDirectory();
        var connection = await factory.ConnectDirectoryAsync(
            await factory.CreateTenantAsync(), directory, input => input with { Ldap = input.Ldap! with { AccountPassword = FakeDirectory.AccountPassword } });
        var person = directory.Add(connection.NewEmail(), TestData.Unique("password"));
        var refused = directory.Add(FakeDirectory.Person(connection.NewEmail()) with { RefusedWith = TestData.Unique("words"), RefusalCode = 53 });
        await factory.CreateUserAsync(connection.Tenant, email: person.Mail[0]);
        using var browser = AuthServerFactory.CreateBrowser(traced);
        var wrong = TestData.Unique("wrong");

        await browser.TypeAddressAsync(connection.Tenant, person.Mail[0]);
        await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], wrong);
        await browser.TypeDirectoryPasswordAsync(connection, refused.Mail[0], wrong);
        await browser.SignInWithDirectoryAsync(connection, person);
        directory.Spoil = (operation, number, _) => operation == 3 ? FakeDirectory.Result(number, 5, 32, refused.RefusedWith!) : FakeDirectory.Result(number, 1, 0);
        await browser.TypeDirectoryPasswordAsync(connection, person.Mail[0], wrong);

        Assert.True(factory.Logs.Contains($"Connection {connection.Id}'s directory refused a password with result code 53"), "Nothing was captured.");
        Assert.True(factory.Logs.Contains($"Connection {connection.Id}'s directory couldn't be used: step Base, result code 32"), "Nothing was captured.");
        Assert.All(
            [person.Password, wrong, person.Mail[0], refused.Mail[0], refused.RefusedWith!, person.Name, person.Id.ToString(), FakeDirectory.AccountPassword.Trim()],
            secret => Assert.False(factory.Logs.Contains(secret), $"{secret} reached the logs."));
    }

    // The oldest first.
    private async Task<IReadOnlyList<AuditEvent>> FailuresAsync(LdapTestConnection connection) =>
        [.. (await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed)).OrderBy(e => e.OccurredAt)];

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);

    // Without what differs from one page to the next whoever it's for: the address, as typed, and the antiforgery token.
    private static string Neutral(string page, string address) =>
        Regex.Replace(page.Replace(address, "address", StringComparison.Ordinal), "value=\"CfDJ[^\"]+\"|nonce=\"[^\"]+\"", "value");
}
