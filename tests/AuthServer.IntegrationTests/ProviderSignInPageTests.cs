using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0030 on the sign-in page: a tenant with identity providers is asked for the address first, whose domain alone decides what comes
/// next. A connection can be the only way in for its domains, administrators apart, and doesn't change who needs a second factor.
/// </summary>
public sealed class ProviderSignInPageTests(AuthServerFactory factory)
{
    private const string PasswordField = "name=\"Input.Password\"";
    private const string AddressField = "name=\"Address\"";
    private const string AddressIsManaged = "Your organization manages your address. Ask your administrator to change it.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_tenant_without_a_provider_asks_for_the_address_and_the_password_as_before()
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.ConnectAsync(tenant, change: input => input with { Enabled = false });
        using var browser = factory.CreateBrowser();

        var page = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);

        Assert.Contains(PasswordField, page);
        Assert.DoesNotContain(AddressField, page);
        Assert.DoesNotContain("Continue", page);
        Assert.DoesNotContain("way=", page);
    }

    [Fact]
    public async Task With_providers_the_page_asks_for_the_address_first_and_shows_a_button_for_each()
    {
        var tenant = await factory.CreateTenantAsync();
        var (one, two) = (await factory.ConnectAsync(tenant), await factory.ConnectAsync(tenant, ConnectionKind.Entra));
        var off = await factory.ConnectAsync(tenant, change: input => input with { Enabled = false });
        using var browser = factory.CreateBrowser();

        var page = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login"), Cancellation);

        Assert.Contains(AddressField, page);
        Assert.DoesNotContain(PasswordField, page);
        Assert.Contains($"Continue with {one.Name}", page);
        Assert.Contains($"Continue with {two.Name}", page);
        Assert.DoesNotContain(off.Name, page);
        Assert.True(Passkeys.AsksForPasskey(page));
        // Its button is gone, and so is what the button did.
        var gone = await browser.PostWithTokenFromAsync(
            tenant.Url("Auth/Account/Login"), tenant.Url("Auth/Account/Login?handler=Continue"), ("Connection", off.Id.ToString()));
        Assert.Equal(HttpStatusCode.OK, gone.StatusCode);
    }

    [Fact]
    public async Task The_domain_alone_decides_what_comes_next_never_whether_the_address_has_an_account()
    {
        var tenant = await factory.CreateTenantAsync();
        var connection = await factory.ConnectAsync(tenant);
        var (there, here) = (await factory.CreateUserAsync(tenant, email: connection.NewEmail()), await factory.CreateUserAsync(tenant));
        using var browser = factory.CreateBrowser();

        foreach (var address in new[] { there.Email!, connection.NewEmail("nobody"), $"{TestData.Unique("nobody")}@{connection.Domain.ToUpperInvariant()}" })
            Upstream.ProviderIn(await browser.TypeAddressAsync(tenant, address), connection);

        foreach (var address in new[] { here.Email!, $"{TestData.Unique("nobody")}@example.test", $"nobody@sub.{connection.Domain}" })
        {
            var response = await browser.TypeAddressAsync(tenant, address);
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            var page = await response.Content.ReadAsStringAsync(Cancellation);
            Assert.Contains(PasswordField, page);
            Assert.Contains($"value=\"{address}\"", page);
        }
    }

    [Fact]
    public async Task The_address_then_the_password_signs_in_to_the_app_and_keeps_what_was_chosen()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, ClientType.Public);
        await factory.ConnectAsync(tenant);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        var login = Oidc.PathOf((await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create()))).Headers.Location!);

        var asked = await browser.PostWithTokenFromAsync(login, $"{login}&handler=Continue", ("Address", user.Email!), ("RememberMe", "true"));
        var page = await asked.Content.ReadAsStringAsync(Cancellation);
        Assert.Matches("<input[^>]*name=\"Input.RememberMe\"[^>]*checked|<input[^>]*checked[^>]*name=\"Input.RememberMe\"", page);
        var form = Regex.Match(page, "<form[^>]*action=\"([^\"]+)\"[^>]*>(?=(?:(?!</form>).)*Input\\.Password)", RegexOptions.Singleline);
        var signedIn = await browser.PostWithTokenFromAsync(
            login, WebUtility.HtmlDecode(form.Groups[1].Value), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        Oidc.CodeFrom(await browser.GetAsync(Oidc.PathOf(signedIn.Headers.Location!)), client);
    }

    [Theory]
    [InlineData("", "Fill in this field.")]
    [InlineData("not an address", "Enter a valid email address.")]
    public async Task An_address_that_is_not_one_is_asked_again(string typed, string message)
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.ConnectAsync(tenant);
        using var browser = factory.CreateBrowser();

        var page = await (await browser.TypeAddressAsync(tenant, typed)).Content.ReadAsStringAsync(Cancellation);

        Assert.Contains(message, page);
        Assert.Contains(AddressField, page);
    }

    [Fact]
    public async Task Only_a_known_problem_shows_a_message_and_only_a_local_url_is_kept()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var login = connection.Tenant.Url("Auth/Account/Login");

        Assert.DoesNotContain("role=\"alert\">", await browser.Http.GetStringAsync($"{login}?problem=%3Cb%3Eyours%3C/b%3E", Cancellation));
        Assert.Contains("role=\"alert\">", await browser.Http.GetStringAsync($"{login}?problem=no_account", Cancellation));

        var response = await browser.UseProviderAsync(connection, connection.Person(user.Email!, null), $"{login}?ReturnUrl=https%3A%2F%2Fevil.example.test");
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
    }

    [Fact]
    public async Task A_required_provider_refuses_the_password_the_passkey_and_forgot_password_with_the_usual_answers()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { Required = true });
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var other = await factory.CreateUserAsync(connection.Tenant);
        var passkey = await factory.AddPasskeyAsync(connection.Tenant, user.Id);
        var emails = factory.Emails.SentTo(user.Email!).Count;
        using var browser = factory.CreateBrowser();
        var password = connection.Tenant.Url("Auth/Account/Login?way=password");

        await Limits.AssertRefusedPasswordAsync(await browser.SubmitFormAsync(password, ("Input.Email", user.Email!), ("Input.Password", TestData.Password)));
        Assert.Contains(Passkeys.Refused, await (await browser.UsePasskeyAsync(connection.Tenant, passkey)).Content.ReadAsStringAsync(Cancellation));
        var forgot = connection.Tenant.Url("Auth/Account/ForgotPassword");
        var (refused, usual) = (
            await (await browser.SubmitFormAsync(forgot, ("Input.Email", user.Email!))).Content.ReadAsStringAsync(Cancellation),
            await (await browser.SubmitFormAsync(forgot, ("Input.Email", other.Email!))).Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(usual, refused);
        await factory.Emails.WaitForAsync(other.Email!);
        Assert.Equal(emails, factory.Emails.SentTo(user.Email!).Count);
        var stored = (await factory.StoredUserAsync(connection.Tenant, user.Id))!;
        Assert.Equal((0, 0), (stored.AccessFailedCount, stored.FailedPasswords));
        var failures = (await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(user.Id))).Where(e => e.Action == AuditActions.UserSignInFailed).ToList();
        Assert.Equal([AuditReasons.ProviderRequired, AuditReasons.ProviderRequired], failures.Select(failure => failure.Reason));

        // Only its own domains, and only while it's enabled.
        await browser.SubmitFormAsync(password, ("Input.Email", other.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(1, await factory.SessionCountAsync(connection.Tenant, other.Id));
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Enabled: false));
        await browser.SubmitFormAsync(password, ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(1, await factory.SessionCountAsync(connection.Tenant, user.Id));
    }

    [Fact]
    public async Task Administrators_keep_their_password_where_a_provider_is_required()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { Required = true });
        var administrator = await factory.CreateUserAsync(connection.Tenant, isAdministrator: true, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();

        var response = await browser.SubmitFormAsync(
            connection.Tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", administrator.Email!), ("Input.Password", TestData.Password));

        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response.Headers.Location!));
    }

    // ADR-0031: another address would take them out of the connection's domains, and give them back a password that works.
    [Fact]
    public async Task A_user_whose_provider_is_required_cannot_change_their_own_address()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var tenant = connection.Tenant;
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        var elsewhere = $"{TestData.Unique("personal")}@example.test";
        var page = tenant.Url("Auth/Account/ChangeEmail");
        using var browser = factory.CreateBrowser();
        await browser.SubmitFormAsync(
            tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Contains("Input.NewEmail", await browser.Http.GetStringAsync(page, Cancellation));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Required: true));

        var shown = await browser.Http.GetStringAsync(page, Cancellation);
        Assert.Contains(AddressIsManaged, shown);
        Assert.DoesNotContain("Input.NewEmail", shown);
        // A form from before, with the right password and with a wrong one: one answer, and the password isn't looked at.
        foreach (var password in new[] { TestData.Password, "not my password at all" })
        {
            var answer = await browser.PostWithTokenFromAsync(tenant.Url("Auth"), page, ("Input.NewEmail", elsewhere), ("Input.CurrentPassword", password));
            Assert.Contains(AddressIsManaged, await answer.Content.ReadAsStringAsync(Cancellation));
        }

        Assert.Equal(ActionTokenService.EmailManaged.Code, (await IssueEmailChangeAsync(tenant, user, elsewhere)).Code);
        Assert.Empty(factory.Emails.SentTo(elsewhere));
        Assert.Empty(await factory.LinksOfAsync(tenant, user.Id));
        Assert.Equal(0, (await factory.StoredUserAsync(tenant, user.Id))!.AccessFailedCount);
        Assert.DoesNotContain(await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id)),
            e => e.Action is AuditActions.UserLinkIssued or AuditActions.UserReauthenticationFailed);

        // An administrator changes it, as before.
        Assert.True(await factory.UseAsync<UserAdminService, bool>(tenant, async users =>
            (await users.UpdateAsync((await users.FindAsync(user.Id))!, new UserChanges(Email: elsewhere), Cancellation)).Succeeded));
    }

    [Fact]
    public async Task A_link_to_another_address_sent_before_the_provider_became_required_changes_nothing()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var tenant = connection.Tenant;
        var user = await factory.CreateUserAsync(tenant, email: connection.NewEmail());
        var elsewhere = $"{TestData.Unique("personal")}@example.test";
        var link = tenant.Url($"Auth/Account/Action?token={(await IssueEmailChangeAsync(tenant, user, elsewhere)).Value}");
        using var browser = factory.CreateBrowser();
        var form = await browser.GetAsync(link);
        Assert.Contains(elsewhere, await form.Content.ReadAsStringAsync(Cancellation));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Required: true));

        const string invalid = "This link is invalid or has expired.";
        Assert.Contains(invalid, await browser.Http.GetStringAsync(link, Cancellation));
        // The page was open already.
        var answer = await browser.PostWithTokenFromAsync(tenant.Url("Auth/Account/ForgotPassword"), link);
        Assert.Contains(invalid, await answer.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(user.Email, (await factory.StoredUserAsync(tenant, user.Id))!.Email);

        // The rule alone stopped it.
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Required: false));
        await browser.SubmitFormAsync(link);
        Assert.Equal(elsewhere, (await factory.StoredUserAsync(tenant, user.Id))!.Email);
    }

    [Fact]
    public async Task An_administrator_changes_their_own_address_where_a_provider_is_required()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { Required = true });
        var administrator = await factory.CreateUserAsync(connection.Tenant, isAdministrator: true, email: connection.NewEmail());
        var elsewhere = $"{TestData.Unique("boss")}@example.test";
        using var browser = factory.CreateBrowser();
        await browser.SubmitFormAsync(
            connection.Tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", administrator.Email!), ("Input.Password", TestData.Password));

        await browser.SubmitFormAsync(
            connection.Tenant.Url("Auth/Account/ChangeEmail"), ("Input.NewEmail", elsewhere), ("Input.CurrentPassword", TestData.Password));
        await browser.SubmitFormAsync(factory.LinkSentTo(elsewhere));

        Assert.Equal(elsewhere, (await factory.StoredUserAsync(connection.Tenant, administrator.Id))!.Email);
    }

    private Task<AdminResult<string>> IssueEmailChangeAsync(TestTenant tenant, User user, string newEmail) =>
        factory.UseAsync<IServiceProvider, AdminResult<string>>(tenant, async services =>
            await services.GetRequiredService<ActionTokenService>().IssueEmailChangeAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!, newEmail, Cancellation));

    [Fact]
    public async Task A_user_s_authenticator_is_still_asked_for_after_the_provider()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var authenticator = await factory.SetUpAuthenticatorAsync(connection.Tenant, user.Id);
        // The provider's own second factor counts only where the connection trusts it.
        var person = connection.Person(user.Email!, null);
        person.Claims["amr"] = new[] { "pwd", "mfa" };
        using var browser = factory.CreateBrowser();

        var response = await browser.UseProviderAsync(connection, person);
        Assert.Equal(connection.Tenant.Url("Auth/Account/LoginCode"), new Uri("https://localhost" + Oidc.PathOf(response.Headers.Location!)).AbsolutePath);
        Assert.Equal(0, await factory.SessionCountAsync(connection.Tenant, user.Id));
        await browser.TypeCodeAsync(connection.Tenant, Totp.Code(authenticator.Key, 1));

        Assert.Equal(1, await factory.SessionCountAsync(connection.Tenant, user.Id));
        var signedIn = Assert.Single(await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal(("fed otp mfa", connection.Id.ToString()), (AuditService.DataOf(signedIn)["amr"], AuditService.DataOf(signedIn)["connection_id"]));

        // A recovery code, then: an "mfa" of its own.
        using var later = factory.CreateBrowser();
        await later.UseProviderAsync(connection, person);
        await later.TypeCodeAsync(connection.Tenant, authenticator.RecoveryCodes[0]);
        Assert.Contains(await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(user.Id)),
            e => e.Action == AuditActions.UserSignedIn && AuditService.DataOf(e)["amr"] == "fed mfa");
    }

    [Fact]
    public async Task A_passkey_can_be_the_second_step_after_the_provider_even_where_the_provider_is_required()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { Required = true });
        await factory.RequireMfaAsync(connection.Tenant, required: true);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var passkey = await factory.AddPasskeyAsync(connection.Tenant, user.Id);
        using var browser = factory.CreateBrowser();

        await browser.UseProviderAsync(connection, connection.Person(user.Email!, null));
        var response = await browser.UsePasskeyAfterPasswordAsync(connection.Tenant, passkey);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var signedIn = Assert.Single(await factory.AuditEventsAboutAsync(connection.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal("fed pop mfa", AuditService.DataOf(signedIn)["amr"]);
    }

    [Theory]
    [InlineData(true, true, false)]
    [InlineData(true, false, true)]
    [InlineData(false, true, true)]
    public async Task A_provider_s_second_factor_counts_only_when_it_is_stated_and_trusted(bool trusted, bool stated, bool asked)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { TrustsSecondFactor = trusted });
        await factory.RequireMfaAsync(connection.Tenant, required: true);
        var client = await factory.CreateClientAsync(connection.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        person.Claims["amr"] = stated ? new[] { "pwd", "mfa" } : new[] { "pwd" };
        using var browser = factory.CreateBrowser();

        var response = await browser.UseProviderAsync(connection, person);

        Assert.Equal(asked ? 0 : 1, await factory.SessionCountAsync(connection.Tenant, user.Id));
        if (asked)
        {
            // They have none: they set one up, after a page that says so.
            var next = await browser.GetAsync(Oidc.PathOf(response.Headers.Location!));
            Assert.StartsWith(connection.Tenant.Url("Auth/Account/LoginSetup"), Oidc.PathOf(next.Headers.Location!));
            return;
        }

        // It holds for the app and its refresh tokens too, in a tenant that requires it.
        var pkce = Pkce.Create();
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!);
        Assert.Equal(["fed", "mfa"], (await Oidc.ValidateAsync(browser.Http, connection.Tenant, tokens.IdentityToken!, client.ClientId)).GetPayloadValue<string[]>("amr"));
    }

    [Theory]
    [InlineData("provider")]
    [InlineData("passkey")]
    public async Task A_lockout_stops_the_password_alone_at_the_page_and_for_the_apps(string way)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var client = await factory.CreateClientAsync(connection.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var passkey = await factory.AddPasskeyAsync(connection.Tenant, user.Id);
        using var byPassword = factory.CreateBrowser();
        var before = await TokensAsync(byPassword, client, user);
        await factory.UseAsync<UserManager<User>, IdentityResult>(connection.Tenant, async users =>
            await users.SetLockoutEndDateAsync((await users.FindByIdAsync(user.Id.ToString()))!, DateTimeOffset.UtcNow.AddMinutes(5)));
        using var browser = factory.CreateBrowser();

        var signIn = way == "provider"
            ? await browser.UseProviderAsync(connection, connection.Person(user.Email!, null))
            : await browser.UsePasskeyAsync(connection.Tenant, passkey);
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(signIn.Headers.Location!));
        var pkce = Pkce.Create();
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!);

        // What the password opened waits, as before.
        var refused = await Oidc.PostTokenRequestAsync(byPassword.Http, client, ("grant_type", "refresh_token"), ("refresh_token", before.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refused.StatusCode);
    }

    [Fact]
    public async Task Pages_speak_the_person_s_language_about_the_provider()
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync("fr", "en", "fr");
        var connection = await factory.ConnectAsync(tenant);
        using var browser = factory.CreateBrowser();

        var page = await browser.Http.GetStringAsync(tenant.Url("Auth/Account/Login?problem=no_account"), Cancellation);

        Assert.Contains($"Continuer avec {connection.Name}", page);
        Assert.Contains("<html lang=\"fr\">", page);
        Assert.DoesNotContain("There is no account", page);
    }

    private static async Task<TokenSet> TokensAsync(TestBrowser browser, TestClient client, User user)
    {
        var pkce = Pkce.Create();
        await browser.SubmitFormAsync(client.Tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        var code = Oidc.CodeFrom(await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid offline_access", pkce)), client);
        return await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
    }
}
