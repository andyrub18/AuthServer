using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0034: which user a SAML provider's answer signs in, by ADR-0030's rules. The provider's word is enough for an address, in the
/// connection's domains alone.
/// </summary>
public sealed class SamlSignInTests(AuthServerFactory factory)
{
    private const string Transient = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient";

    private const string EmailFormat = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Someone_with_an_address_of_the_connection_is_linked_and_signed_in_to_the_app_they_came_from()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        var connection = await factory.ConnectSamlAsync(tenant);
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        var person = SamlConnection.Person(user.Email!);
        var pkce = Pkce.Create();
        using var browser = factory.CreateBrowser();
        // An app's own state is as long as it likes: the journey takes several cookies.
        var request = QueryHelpers.AddQueryString(Oidc.AuthorizeUrl(client, "openid email", pkce), "app_state", new string('s', 5000));
        var login = Oidc.PathOf((await browser.GetAsync(request)).Headers.Location!);

        var ask = await browser.GoToSamlAsync(connection, login);
        Assert.True(browser.Cookies.GetAllCookies().Count(cookie => cookie.Name.StartsWith(Saml.JourneyCookie, StringComparison.Ordinal)) > 1);
        var back = await browser.FinishAsync(connection, await browser.AnswerAsync(factory, connection, ask, person));
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.PathOf(back.Headers.Location!)), client);
        var idToken = await Oidc.ValidateAsync(
            browser.Http, tenant, (await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce)).IdentityToken!, client.ClientId);

        Assert.Equal(user.Id.ToString(), idToken.Subject);
        Assert.Equal(["fed"], idToken.GetPayloadValue<string[]>("amr"));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(tenant, user.Id));
        Assert.Equal((connection.Id, person.NameId), (link.ConnectionId, link.Subject));
        var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));
        Assert.Single(events, e => e.Action == AuditActions.UserExternalLoginAdded);
        var signedIn = Assert.Single(events, e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal(("fed", connection.Id.ToString()), (AuditService.DataOf(signedIn)["amr"], AuditService.DataOf(signedIn)["connection_id"]));
        Assert.DoesNotContain(events, e => e.Data?.Contains(person.NameId, StringComparison.Ordinal) == true);
    }

    [Fact]
    public async Task Once_linked_the_provider_s_id_for_them_is_enough_whatever_it_says_of_their_address()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = SamlConnection.Person(user.Email!);
        using var first = factory.CreateBrowser();
        await first.SignInWithSamlAsync(factory, connection, person);
        using var second = factory.CreateBrowser();

        await second.SignInWithSamlAsync(factory, connection, SamlConnection.Person("elsewhere@example.org", person.NameId));

        Assert.Equal(user.Email, (await factory.StoredUserAsync(connection.Tenant, user.Id))!.Email);
        Assert.NotNull(Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).LastUsedAt);
        // And the address that they had there opens nothing for the next person who gets it.
        using var next = factory.CreateBrowser();
        await next.AssertNotSignedInAsync(
            connection.Tenant, await next.UseSamlAsync(factory, connection, SamlConnection.Person(user.Email!)), Upstream.Refused);
    }

    [Fact]
    public async Task An_address_outside_the_connection_s_domains_links_no_one()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync(), input => input with { CreateUsers = true });
        var elsewhere = await factory.CreateUserAsync(connection.Tenant);
        var subdomain = await factory.CreateUserAsync(connection.Tenant, email: $"{TestData.Unique("user")}@mail.{connection.Domain}");

        foreach (var user in new[] { elsewhere, subdomain })
        {
            using var browser = factory.CreateBrowser();
            var response = await browser.UseSamlAsync(factory, connection, SamlConnection.Person(user.Email!));

            await browser.AssertNotSignedInAsync(connection.Tenant, response, Upstream.Refused);
            Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        }

        var failures = await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal([AuditReasons.EmailNotTrusted, AuditReasons.EmailNotTrusted], failures.Select(failure => failure.Reason));
    }

    [Fact]
    public async Task Someone_without_an_account_is_told_so_unless_the_connection_creates_users()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var email = connection.NewEmail();
        var person = new SamlAnswer(
            TestData.Unique("name"), ("urn:oid:0.9.2342.19200300.100.1.3", email), ("urn:oid:2.5.4.42", "Grace"), ("urn:oid:2.5.4.4", "Hopper"));
        using var browser = factory.CreateBrowser();

        await browser.AssertNotSignedInAsync(connection.Tenant, await browser.UseSamlAsync(factory, connection, person), "no_account");
        Assert.Null(await factory.UserWithEmailAsync(connection.Tenant, email));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(CreateUsers: true));
        await browser.SignInWithSamlAsync(factory, connection, person);

        var created = (await factory.UserWithEmailAsync(connection.Tenant, email))!;
        Assert.Equal(("Grace", "Hopper", true, null, UserStatus.Active, false),
            (created.FirstName, created.LastName, created.EmailConfirmed, created.PasswordHash, created.Status, created.IsAdministrator));
    }

    [Fact]
    public async Task A_name_that_is_an_address_signs_in_too()
    {
        // Google's app and others send nothing else.
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();

        await browser.SignInWithSamlAsync(factory, connection, new SamlAnswer(user.Email!) { NameIdFormat = EmailFormat });

        Assert.Equal(user.Email, Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id)).Subject);
    }

    [Fact]
    public async Task A_name_that_changes_at_each_sign_in_is_refused_unless_an_attribute_has_a_lasting_one()
    {
        var tenant = await factory.CreateTenantAsync();
        var byName = await factory.ConnectSamlAsync(tenant);
        var byAttribute = await factory.ConnectSamlAsync(tenant, input => input with { SubjectAttribute = "employeeNumber" });
        var (first, second) = (await factory.CreateUserAsync(tenant, email: byName.NewEmail()), await factory.CreateUserAsync(tenant, email: byAttribute.NewEmail()));
        var number = TestData.Unique("number");
        using var refused = factory.CreateBrowser();
        using var accepted = factory.CreateBrowser();

        await refused.AssertNotSignedInAsync(
            tenant, await refused.UseSamlAsync(factory, byName, SamlConnection.Person(first.Email!) with { NameIdFormat = Transient }), Upstream.Refused);
        await accepted.SignInWithSamlAsync(
            factory, byAttribute,
            new SamlAnswer(TestData.Unique("name"), ("email", second.Email!), ("employeeNumber", number)) { NameIdFormat = Transient });

        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, first.Id));
        Assert.True(factory.Logs.Contains($"The answer of connection {byName.Id}'s provider was refused (NoSubject)."));
        Assert.Equal(number, Assert.Single(await factory.ExternalLoginsOfAsync(tenant, second.Id)).Subject);
    }

    [Fact]
    public async Task An_administrator_is_linked_by_themselves_alone_and_never_by_their_address()
    {
        var tenant = await factory.CreateTenantAsync();
        var connection = await factory.ConnectSamlAsync(tenant);
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true, email: connection.NewEmail("boss"));
        var person = SamlConnection.Person(administrator.Email!);
        using var stranger = factory.CreateBrowser();
        await stranger.AssertNotSignedInAsync(tenant, await stranger.UseSamlAsync(factory, connection, person), Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));

        // Their own session comes back only with our own redirect, not with the provider's post.
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        var add = tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}");
        var ask = Saml.AskIn(await browser.SubmitFormAsync(add, ("Password", TestData.Password)), connection);
        Assert.True(ask.Fresh);
        var back = await browser.FinishAsync(connection, await browser.AnswerAsync(factory, connection, ask, person));

        Assert.Equal(tenant.Url("Auth/Account/ExternalLogins?done=added"), Oidc.PathOf(back.Headers.Location!));
        Assert.Equal(person.NameId, Assert.Single(await factory.ExternalLoginsOfAsync(tenant, administrator.Id)).Subject);
        await stranger.SignInWithSamlAsync(factory, connection, person);
    }

    [Theory]
    [InlineData(true, "https://refeds.org/profile/mfa", null, false)]
    [InlineData(true, "urn:oasis:names:tc:SAML:2.0:ac:classes:Password", "http://schemas.microsoft.com/claims/multipleauthn", false)]
    [InlineData(true, "urn:oasis:names:tc:SAML:2.0:ac:classes:Password", null, true)]
    [InlineData(false, "https://refeds.org/profile/mfa", "http://schemas.microsoft.com/claims/multipleauthn", true)]
    public async Task The_provider_s_second_factor_counts_when_the_connection_trusts_it_and_the_provider_says_so(
        bool trusted, string context, string? methods, bool asked)
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync(), input => input with { TrustsSecondFactor = trusted });
        await factory.RequireMfaAsync(connection.Tenant, required: true);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        (string, string)[] attributes = methods is null
            ? [("email", user.Email!)]
            : [("email", user.Email!), ("http://schemas.microsoft.com/claims/authnmethodsreferences", methods)];
        using var browser = factory.CreateBrowser();

        var response = await browser.UseSamlAsync(factory, connection, new SamlAnswer(TestData.Unique("name"), attributes) { Context = context });

        Assert.Equal(asked ? 0 : 1, await factory.SessionCountAsync(connection.Tenant, user.Id));
        if (asked)
        {
            var next = await browser.GetAsync(Oidc.PathOf(response.Headers.Location!));
            Assert.StartsWith(connection.Tenant.Url("Auth/Account/LoginSetup"), Oidc.PathOf(next.Headers.Location!));
        }
    }

    [Fact]
    public async Task An_app_that_wants_a_sign_in_now_has_the_provider_ask_again()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var client = await factory.CreateClientAsync(connection.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();
        async Task<SamlAsk> AskAsync(string? prompt)
        {
            var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt));
            return await browser.GoToSamlAsync(connection, Oidc.PathOf(response.Headers.Location!));
        }

        Assert.False((await AskAsync(null)).Fresh);
        Assert.True((await AskAsync("login")).Fresh);
    }

    [Fact]
    public async Task A_required_saml_provider_is_the_only_way_in_for_its_addresses()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync(), input => input with { Required = true });
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();

        var password = await browser.TypePasswordAsync(connection.Tenant, user.Email!);
        var typed = await browser.TypeAddressAsync(connection.Tenant, user.Email!);

        Assert.Equal(HttpStatusCode.OK, password.StatusCode);
        var ask = Saml.AskIn(typed, connection);
        // The typed address stays here.
        Assert.DoesNotContain(user.Email!, ask.Xml);
        Assert.DoesNotContain(user.Email!, Uri.UnescapeDataString(typed.Headers.Location!.AbsoluteUri));
        var back = await browser.FinishAsync(connection, await browser.AnswerAsync(factory, connection, ask, SamlConnection.Person(user.Email!)));
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(back.Headers.Location!));
    }

    [Fact]
    public async Task One_provider_of_two_tenants_signs_in_to_the_one_it_was_asked_for()
    {
        var theirs = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var ours = await factory.ConnectSamlAsync(
            await factory.CreateTenantAsync(), input => input with { Domains = [theirs.Domain] }, theirs.Provider);
        var email = theirs.NewEmail();
        var (here, there) = (await factory.CreateUserAsync(ours.Tenant, email: email), await factory.CreateUserAsync(theirs.Tenant, email: email));
        using var browser = factory.CreateBrowser();

        await browser.SignInWithSamlAsync(factory, ours, SamlConnection.Person(email));

        Assert.Equal((1, 0), (await factory.SessionCountAsync(ours.Tenant, here.Id), await factory.SessionCountAsync(theirs.Tenant, there.Id)));
        Assert.Empty(await factory.ExternalLoginsOfAsync(theirs.Tenant, there.Id));
        // Nor does an answer for the one do for the other: it names another audience, address and request.
        var ask = await browser.GoToSamlAsync(theirs);
        var forOurs = await browser.GoToSamlAsync(ours);
        var response = await browser.PostFromAnotherSiteAsync(
            factory, theirs.Path("acs"), ("SAMLResponse", ours.Provider.Answer(forOurs, SamlConnection.Person(email))), ("RelayState", ask.RelayState));
        await browser.AssertNotSignedInAsync(theirs.Tenant, response, Upstream.Refused);
    }

    [Fact]
    public async Task Nothing_the_provider_or_the_person_wrote_reaches_the_logs_even_at_Trace()
    {
        await using var microsoft = factory.WithTraceLogging("Microsoft");
        await using var ours = factory.WithTraceLogging("AuthServer");
        foreach (var server in new[] { microsoft, ours })
        {
            var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync(), input => input with { CreateUsers = true });
            var (email, first, last) = (connection.NewEmail(), TestData.Unique("Grace"), TestData.Unique("Hopper"));
            var person = new SamlAnswer(TestData.Unique("name"), ("email", email), ("givenName", first), ("sn", last));
            using var browser = AuthServerFactory.CreateBrowser(server);
            var ask = await browser.GoToSamlAsync(connection);
            var refused = connection.Provider.Answer(ask, person with { ForgedKey = true });
            await browser.PostFromAnotherSiteAsync(server, connection.Path("acs"), ("SAMLResponse", refused), ("RelayState", ask.RelayState));
            await browser.SignInWithSamlAsync(server, connection, person);

            var secrets = new Dictionary<string, string>
            {
                ["the address"] = email,
                ["the provider's id for them"] = person.NameId,
                ["their first name"] = first,
                ["their last name"] = last,
                ["a refused answer"] = refused[^200..],
            };
            Assert.All(secrets, secret => Assert.False(factory.Logs.Contains(secret.Value), $"{secret.Key} reached the logs."));
        }
    }

    [Fact]
    public async Task A_disabled_user_is_refused()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = SamlConnection.Person(user.Email!);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithSamlAsync(factory, connection, person);
        await factory.UseAsync<UserManager<User>, IdentityResult>(connection.Tenant, async users =>
        {
            var stored = (await users.FindByIdAsync(user.Id.ToString()))!;
            stored.DisabledAt = DateTimeOffset.UtcNow;
            return await users.UpdateSecurityStampAsync(stored);
        });

        await browser.AssertNotSignedInAsync(connection.Tenant, await browser.UseSamlAsync(factory, connection, person), Upstream.Refused);
    }
}
