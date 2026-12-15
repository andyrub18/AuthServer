using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// Emailed links sent by the admin API and the console (ADR-0003, ADR-0004): an invitation confirms the email and sets the first
/// password, a reset sets a new one, and the page then offers the way back to the app that asked.
/// </summary>
public sealed class InvitationTests(AuthServerFactory factory)
{
    private const string NewPassword = "New-Passw0rd";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_invited_user_sets_their_password_and_goes_back_to_the_client()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);

        var sent = await SendActionEmailAsync(browser, token, id,
            new { actions = new[] { "verify_email", "set_password" }, clientId = client.ClientId, redirectUri = client.RedirectUri });

        Assert.Equal(HttpStatusCode.NoContent, sent.StatusCode);
        var message = factory.Emails.LastSentTo(email);
        Assert.Equal("Set up your account", message?.Subject);
        var link = factory.LinkSentTo(email);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Action?token="), link);
        Assert.Contains($"Choose a password for <strong>{email}</strong>", await ReadAsync(await browser.GetAsync(link)));

        var page = await ReadAsync(await SetPasswordAsync(browser, link, NewPassword));

        Assert.Contains("Password set", page);
        Assert.Contains($"href=\"{client.RedirectUri}\"", page);
        Assert.Contains("Continue to Test client", page);
        var user = await FindUserAsync(id);
        Assert.True(user!.EmailConfirmed);
        Assert.Equal(UserStatus.Active, user.Status);
        using var signIn = factory.CreateBrowser();
        await signIn.SignInAsync(factory.Tenant, email, NewPassword);
    }

    [Fact]
    public async Task Emailed_links_point_at_the_public_origin_whatever_host_the_caller_names()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var forged = new Uri("https://attacker.example");

        // The token's issuer follows the forged host too, so the admin API accepts the call made through it.
        var tokenResponse = await browser.Http.PostAsync(new Uri(forged, factory.Tenant.Url("connect/token")), new FormUrlEncodedContent(
        [
            KeyValuePair.Create("grant_type", "client_credentials"), KeyValuePair.Create("scope", AdminScopes.UsersManage),
            KeyValuePair.Create("client_id", service.ClientId), KeyValuePair.Create("client_secret", service.Secret!),
        ]), Cancellation);
        var token = (await AdminApi.ReadJsonAsync(tokenResponse)).GetProperty("access_token").GetString();
        var request = new HttpRequestMessage(HttpMethod.Post, new Uri(forged, factory.Tenant.Url($"api/admin/v1/users/{user.Id}/action-email")))
        {
            Content = System.Net.Http.Json.JsonContent.Create(new { actions = new[] { "set_password" } }),
        };
        request.Headers.Authorization = new("Bearer", token);

        var response = await browser.Http.SendAsync(request, Cancellation);

        Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        var link = factory.Emails.LastSentTo(user.Email!)!.TextBody.Split(Environment.NewLine)[^1];
        Assert.StartsWith(AuthServerFactory.PublicOrigin + factory.Tenant.Url("Auth/Account/Action?token="), link);
    }

    [Fact]
    public async Task Without_a_redirect_uri_the_page_offers_the_client_s_home_url()
    {
        var client = await factory.CreateClientWithHomeAsync(factory.Tenant, "https://home.example.test/start");
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);

        await SendActionEmailAsync(browser, token, id, new { actions = new[] { "verify_email", "set_password" }, clientId = client.ClientId });
        var page = await ReadAsync(await SetPasswordAsync(browser, factory.LinkSentTo(email), NewPassword));

        Assert.Contains("href=\"https://home.example.test/start\"", page);
    }

    [Fact]
    public async Task A_refused_password_leaves_the_link_working()
    {
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);
        await SendActionEmailAsync(browser, token, id, new { actions = new[] { "verify_email", "set_password" } });
        var link = factory.LinkSentTo(email);

        var weak = await ReadAsync(await SetPasswordAsync(browser, link, "short"));
        var mismatched = await ReadAsync(await SetPasswordAsync(browser, link, NewPassword, confirm: NewPassword + "x"));

        Assert.Contains("Passwords must be at least 8 characters.", weak);
        Assert.Contains("The passwords don&#x27;t match.", mismatched);
        Assert.Equal(UserStatus.Invited, (await FindUserAsync(id))!.Status);
        Assert.Contains("Password set", await ReadAsync(await SetPasswordAsync(browser, link, NewPassword)));
        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await SetPasswordAsync(browser, link, NewPassword)));
    }

    [Fact]
    public async Task A_password_reset_ends_the_user_s_sessions()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var signedIn = factory.CreateBrowser();
        await signedIn.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();

        await SendActionEmailAsync(browser, token, user.Id, new { actions = new[] { "set_password" } });
        Assert.Equal("Set a new password", factory.Emails.LastSentTo(user.Email!)?.Subject);
        var page = await ReadAsync(await SetPasswordAsync(browser, factory.LinkSentTo(user.Email!), NewPassword));

        Assert.Contains("Password set", page);
        Assert.Contains("Go to sign in", page);
        // The rows go at once (ADR-0002): the stamp check alone would wait for its next interval in production.
        Assert.Empty(await factory.UseAsync<SessionService, IReadOnlyList<Session>>(factory.Tenant, sessions =>
            sessions.ListActiveAsync(user.Id, Cancellation)));
        Assert.Equal(HttpStatusCode.Redirect, (await signedIn.GetAsync(factory.Tenant.Url("Auth"))).StatusCode);
        await browser.SignInAsync(factory.Tenant, user.Email!, NewPassword);
    }

    [Fact]
    public async Task Disabling_a_user_voids_their_pending_links()
    {
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);
        await SendActionEmailAsync(browser, token, id, new { actions = new[] { "verify_email", "set_password" } });
        var link = factory.LinkSentTo(email);

        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{id}/disable");
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{id}/enable");

        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await browser.GetAsync(link)));
    }

    [Fact]
    public async Task No_link_is_sent_to_a_disabled_user()
    {
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{id}/disable");

        var response = await SendActionEmailAsync(browser, token, id, new { actions = new[] { "set_password" } });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal("user.disabled", await AdminApi.ProblemCodeAsync(response));
        Assert.Null(factory.Emails.LastSentTo(email));
    }

    [Fact]
    public async Task A_link_returns_only_to_one_of_the_client_s_own_addresses()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);

        object[] refused =
        [
            new { actions = new[] { "set_password" }, clientId = client.ClientId, redirectUri = "https://evil.example.test/callback" },
            new { actions = new[] { "set_password" }, clientId = client.ClientId, redirectUri = client.RedirectUri + "/more" },
            new { actions = new[] { "set_password" }, clientId = client.ClientId },
            new { actions = new[] { "set_password" }, clientId = service.ClientId },
            new { actions = new[] { "set_password" }, clientId = "unknown-client" },
            new { actions = new[] { "set_password" }, redirectUri = client.RedirectUri },
        ];

        foreach (var body in refused)
        {
            var response = await SendActionEmailAsync(browser, token, id, body);
            Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        }

        Assert.Null(factory.Emails.LastSentTo(email));
    }

    [Theory]
    [InlineData("""{"actions":["update_profile"]}""")]
    [InlineData("""{"actions":[]}""")]
    [InlineData("""{"actions":["set_password"],"lifetimeSeconds":0}""")]
    [InlineData("""{"actions":["set_password"],"lifetimeSeconds":2592001}""")]
    public async Task An_invalid_action_email_answers_400(string json)
    {
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, _) = await CreateUserAsync(browser, token);

        var response = await SendActionEmailAsync(browser, token, id, new StringContent(json, System.Text.Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task A_link_s_lifetime_can_be_chosen()
    {
        var token = await ServiceTokenAsync();
        using var browser = factory.CreateBrowser();
        var (id, email) = await CreateUserAsync(browser, token);

        await SendActionEmailAsync(browser, token, id, new { actions = new[] { "set_password" }, lifetimeSeconds = 600 });

        var pending = await factory.UseAsync<ActionTokenService, PendingAction?>(factory.Tenant, tokens =>
            tokens.FindAsync(TestData.SecretOf(factory.LinkSentTo(email)), Cancellation));
        Assert.Equal(TimeSpan.FromMinutes(10), pending!.Token.ExpiresAt - pending.Token.CreatedAt);
    }

    [Fact]
    public async Task An_administrator_invites_a_user_from_the_console()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var email = $"{TestData.Unique("invited")}@example.test";

        var response = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Users/Invite"),
            ("Input.Email", email), ("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"));

        Assert.Contains("Invitation sent", await ReadAsync(response));
        var invited = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
        Assert.Equal(UserStatus.Invited, invited!.Status);
        Assert.False(invited.IsAdministrator);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Action?token="), factory.LinkSentTo(email));
        var listed = await ReadAsync(await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Users"), ("Search.Query", email)));
        Assert.Contains($"{email}</a></td>", listed);
        Assert.Contains("<td>Invited</td>", listed);
    }

    private async Task<string> ServiceTokenAsync()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);
    }

    private async Task<(Guid Id, string Email)> CreateUserAsync(TestBrowser browser, string token)
    {
        var email = $"{TestData.Unique("invited")}@example.test";
        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users", new { email });
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return ((await AdminApi.ReadJsonAsync(response)).GetProperty("id").GetGuid(), email);
    }

    private Task<HttpResponseMessage> SendActionEmailAsync(TestBrowser browser, string token, Guid id, object body) =>
        AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{id}/action-email", body);

    /// <summary>What the link page's form does: posts the secret and the password, in the body, to the bare page.</summary>
    private Task<HttpResponseMessage> SetPasswordAsync(TestBrowser browser, string link, string password, string? confirm = null) =>
        browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", password), ("Input.ConfirmPassword", confirm ?? password));

    private Task<User?> FindUserAsync(Guid id) =>
        factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindAsync(id));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
