using System.Net;
using System.Text;
using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The admin API (ADR-0004): service clients' tokens from the URL's tenant, for the admin API's audience, with the scope each
/// operation needs. Answers are JSON; failures are problems with a stable code.
/// </summary>
public sealed class AdminApiTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_service_client_gets_an_access_token_for_the_admin_api_only()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var response = await Oidc.PostTokenRequestAsync(browser.Http, service, ("grant_type", "client_credentials"), ("scope", AdminScopes.UsersRead));
        var body = await AdminApi.ReadJsonAsync(response);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.False(body.TryGetProperty("id_token", out _));
        Assert.False(body.TryGetProperty("refresh_token", out _));
        var token = await Oidc.ValidateAsync(browser.Http, factory.Tenant, body.GetProperty("access_token").GetString()!, AdminScopes.Audience);
        Assert.Equal(service.ClientId, token.Subject);
    }

    [Fact]
    public async Task A_service_client_s_api_token_carries_its_api_s_audience_and_not_the_admin_api_s()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, api);
        using var browser = factory.CreateBrowser();

        var accessToken = await Oidc.ClientCredentialsAsync(browser.Http, service, api);

        await Oidc.ValidateAsync(browser.Http, factory.Tenant, accessToken, audience: api);
        Assert.False((await Oidc.TryValidateAsync(browser.Http, factory.Tenant, accessToken, AdminScopes.Audience)).IsValid);
        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, accessToken, HttpMethod.Post, "users/lookup", new { email = "a@example.test" });
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_sign_in_client_can_t_ask_for_the_admin_api_s_scopes()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, $"openid {AdminScopes.UsersManage}", Pkce.Create()));

        // OpenIddict's own check: the client has no permission for the scope. No redirect, so no code.
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task The_admin_api_s_scopes_are_refused_to_a_user_even_if_a_client_s_permissions_allow_them()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        await factory.UseAsync<IOpenIddictApplicationManager, bool>(factory.Tenant, async applications =>
        {
            var application = (await applications.FindByClientIdAsync(client.ClientId, Cancellation))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, Cancellation);
            descriptor.Permissions.Add(OpenIddictConstants.Permissions.Prefixes.Scope + AdminScopes.UsersManage);
            await applications.UpdateAsync(application, descriptor, Cancellation);
            return true;
        });
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, $"openid {AdminScopes.UsersManage}", Pkce.Create()));

        var parameters = Oidc.RedirectParameters(response, client);
        Assert.Equal("invalid_scope", parameters["error"]);
        Assert.False(parameters.ContainsKey("code"));
    }

    [Fact]
    public async Task Without_a_token_the_admin_api_answers_401_with_a_problem()
    {
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token: null, HttpMethod.Get, $"users/{Guid.NewGuid()}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("Bearer", Assert.Single(response.Headers.WwwAuthenticate).Scheme);
        Assert.Equal("unauthorized", await AdminApi.ProblemCodeAsync(response));
    }

    // ADR-0007: every answer of the admin API, refusals included. The authentication handler writes these, not the endpoints.
    [Fact]
    public async Task Refusals_are_never_cached_either()
    {
        var reader = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var anonymous = await AdminApi.SendAsync(browser.Http, factory.Tenant, token: null, HttpMethod.Get, $"users/{Guid.NewGuid()}");
        var forbidden = await AdminApi.SendAsync(browser.Http, factory.Tenant, reader, HttpMethod.Post, $"users/{Guid.NewGuid()}/disable");

        Assert.Equal((HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden), (anonymous.StatusCode, forbidden.StatusCode));
        Assert.All([anonymous, forbidden], response => Assert.True(response.Headers.CacheControl?.NoStore));
    }

    [Fact]
    public async Task A_malformed_token_is_refused()
    {
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, "not-a-token", HttpMethod.Get, $"users/{Guid.NewGuid()}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Contains("invalid_token", response.Headers.WwwAuthenticate.ToString());
    }

    [Fact]
    public async Task Another_tenant_s_service_token_is_refused()
    {
        var other = await factory.CreateTenantAsync();
        var theirUser = await factory.CreateUserAsync(other);
        var token = await ServiceTokenAsync(other, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{theirUser.Id}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task A_user_s_access_token_is_refused()
    {
        var api = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, api);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"openid {api}", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, tokens.AccessToken, HttpMethod.Get, $"users/{user.Id}");

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Reading_needs_a_read_or_manage_scope_and_changing_needs_manage()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var reader = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        var manager = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var readByReader = await AdminApi.SendAsync(browser.Http, factory.Tenant, reader, HttpMethod.Get, $"users/{user.Id}");
        var readByManager = await AdminApi.SendAsync(browser.Http, factory.Tenant, manager, HttpMethod.Get, $"users/{user.Id}");
        var disabledByReader = await AdminApi.SendAsync(browser.Http, factory.Tenant, reader, HttpMethod.Post, $"users/{user.Id}/disable");

        Assert.Equal(HttpStatusCode.OK, readByReader.StatusCode);
        Assert.Equal(HttpStatusCode.OK, readByManager.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, disabledByReader.StatusCode);
        Assert.Contains("insufficient_scope", disabledByReader.Headers.WwwAuthenticate.ToString());
        Assert.Equal("insufficient_scope", await AdminApi.ProblemCodeAsync(disabledByReader));
        Assert.Equal(UserStatus.Active, (await FindUserAsync(user.Id))!.Status);
    }

    [Fact]
    public async Task Outside_a_tenant_the_admin_api_is_not_there()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, $"/api/admin/v1/users/{Guid.NewGuid()}");
        request.Headers.Authorization = new("Bearer", token);

        var response = await browser.Http.SendAsync(request, Cancellation);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Creating_a_user_returns_them_as_invited_with_their_location()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        var email = $"{TestData.Unique("new")}@example.test";
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email, firstName = "Grace", lastName = "Hopper", language = "fr" });
        var body = await AdminApi.ReadJsonAsync(response);

        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        var id = body.GetProperty("id").GetGuid();
        Assert.Equal(factory.Tenant.Url($"api/admin/v1/users/{id}"), response.Headers.Location?.OriginalString);
        Assert.Equal(email, body.GetProperty("email").GetString());
        Assert.Equal("invited", body.GetProperty("status").GetString());
        Assert.False(body.GetProperty("emailVerified").GetBoolean());
        Assert.Equal("fr", body.GetProperty("language").GetString());
        Assert.False(body.TryGetProperty("isAdministrator", out _));
        var created = await FindUserAsync(id);
        Assert.NotNull(created);
        Assert.Null(created.PasswordHash);
        Assert.False(created.IsAdministrator);
    }

    [Fact]
    public async Task A_user_can_be_created_with_a_given_id_once()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        var id = Guid.CreateVersion7();
        using var browser = factory.CreateBrowser();

        var first = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email = $"{TestData.Unique("given")}@example.test", id });
        var second = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email = $"{TestData.Unique("given")}@example.test", id });

        Assert.Equal(id, (await AdminApi.ReadJsonAsync(first)).GetProperty("id").GetGuid());
        Assert.Equal(HttpStatusCode.Conflict, second.StatusCode);
        Assert.Equal(UserAdminService.IdTaken.Code, await AdminApi.ProblemCodeAsync(second));
    }

    [Fact]
    public async Task Creating_a_user_with_a_taken_email_answers_409_with_the_existing_user_s_id()
    {
        var existing = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email = existing.Email!.ToUpperInvariant() });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        var problem = await AdminApi.ReadJsonAsync(response);
        Assert.Equal(UserAdminService.EmailTaken.Code, problem.GetProperty("code").GetString());
        Assert.Equal(existing.Id, problem.GetProperty("userId").GetGuid());
    }

    [Fact]
    public async Task The_same_email_in_another_tenant_is_another_user()
    {
        var other = await factory.CreateTenantAsync();
        var theirs = await factory.CreateUserAsync(other);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var found = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/lookup", new { email = theirs.Email });
        var read = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{theirs.Id}");
        var created = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users", new { email = theirs.Email });

        Assert.Empty((await AdminApi.ReadJsonAsync(found)).GetProperty("items").EnumerateArray());
        Assert.Equal(HttpStatusCode.NotFound, read.StatusCode);
        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(read));
        Assert.Equal(HttpStatusCode.Created, created.StatusCode);
        Assert.NotEqual(theirs.Id, (await AdminApi.ReadJsonAsync(created)).GetProperty("id").GetGuid());
    }

    [Theory]
    [InlineData("""{"firstName":"Grace"}""")]
    [InlineData("""{"email":"a@example.test","first_name":"Grace"}""")]
    [InlineData("""{"email":"a@example.test","language":"French"}""")]
    [InlineData("""{"email":"not an email"}""")]
    [InlineData("""{"email":"a@example.test","id":"00000000-0000-0000-0000-000000000000"}""")]
    [InlineData("not json")]
    public async Task An_invalid_user_answers_400(string json)
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new StringContent(json, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task A_body_that_isn_t_json_answers_415()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new FormUrlEncodedContent([KeyValuePair.Create("email", "a@example.test")]));

        Assert.Equal(HttpStatusCode.UnsupportedMediaType, response.StatusCode);
    }

    [Fact]
    public async Task Users_are_looked_up_by_their_exact_email_sent_in_the_body()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var found = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/lookup", new { email = user.Email!.ToUpperInvariant() });
        var prefix = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/lookup", new { email = user.Email![..8] });
        var missing = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/lookup", new { email = " " });
        var inUrl = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users?email={Uri.EscapeDataString(user.Email!)}");

        var item = Assert.Single((await AdminApi.ReadJsonAsync(found)).GetProperty("items").EnumerateArray());
        Assert.Equal(user.Id, item.GetProperty("id").GetGuid());
        Assert.Equal("active", item.GetProperty("status").GetString());
        Assert.Empty((await AdminApi.ReadJsonAsync(prefix)).GetProperty("items").EnumerateArray());
        Assert.Equal(HttpStatusCode.BadRequest, missing.StatusCode);
        // No route takes an email address in its URL (CLAUDE.md, rule 7).
        Assert.Contains(inUrl.StatusCode, new[] { HttpStatusCode.NotFound, HttpStatusCode.MethodNotAllowed });
    }

    [Fact]
    public async Task Disabling_a_user_ends_their_sessions_and_refuses_sign_in_and_refresh()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);

        var disabled = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/disable");

        Assert.Equal(HttpStatusCode.NoContent, disabled.StatusCode);
        Assert.Empty(await SessionsOfAsync(user));
        var authorize = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));
        Assert.Equal("login_required", Oidc.RedirectParameters(authorize, client)["error"]);
        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        Assert.Contains("invalid_grant", await refresh.Content.ReadAsStringAsync(Cancellation));
        using var again = factory.CreateBrowser();
        var signIn = await again.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
        Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
        Assert.Contains("Invalid email or password.", await signIn.Content.ReadAsStringAsync(Cancellation));
        var read = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{user.Id}"));
        Assert.Equal("disabled", read.GetProperty("status").GetString());
    }

    [Fact]
    public async Task A_disabled_user_with_an_unconfirmed_email_gets_the_common_sign_in_answer()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/disable");

        var signIn = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        var page = await signIn.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains("Invalid email or password.", page);
        Assert.DoesNotContain("Confirm your email address", page);
    }

    [Fact]
    public async Task A_disabled_user_with_an_unconfirmed_email_is_never_locked_out()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/disable");

        // A lockout message would tell which disabled accounts exist: their guesses aren't counted.
        for (var attempt = 0; attempt < 6; attempt++)
        {
            var signIn = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", "Wrong-Passw0rd"));
            Assert.Contains("Invalid email or password.", await signIn.Content.ReadAsStringAsync(Cancellation));
        }

        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        var failures = events.Where(e => e.Action == AuditActions.UserSignInFailed).ToList();
        Assert.Equal(6, failures.Count);
        Assert.All(failures, e => Assert.Equal(AuditReasons.Disabled, e.Reason));
        Assert.DoesNotContain(events, e => e.Action == AuditActions.UserLockedOut);
    }

    [Fact]
    public async Task A_service_client_can_t_ask_for_an_identity_token()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var response = await Oidc.PostTokenRequestAsync(browser.Http, service,
            ("grant_type", "client_credentials"), ("scope", $"openid {AdminScopes.UsersRead}"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.False((await AdminApi.ReadJsonAsync(response)).TryGetProperty("access_token", out _));
    }

    [Fact]
    public async Task The_admin_api_doesn_t_change_authserver_s_administrators()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);

        string[] changes = ["disable", "sessions/end"];
        foreach (var change in changes)
        {
            var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{administrator.Id}/{change}");
            Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
            Assert.Equal(UserAdminService.Protected.Code, await AdminApi.ProblemCodeAsync(response));
        }

        var email = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{administrator.Id}/action-email",
            new { actions = new[] { "set_password" } });
        Assert.Equal(UserAdminService.Protected.Code, await AdminApi.ProblemCodeAsync(email));
        Assert.Null(factory.Emails.LastSentTo(administrator.Email!));
        Assert.Single(await SessionsOfAsync(administrator));
        var read = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{administrator.Id}");
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
    }

    [Fact]
    public async Task The_admin_api_doesn_t_enable_a_disabled_administrator()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
        {
            var stored = (await users.FindByIdAsync(administrator.Id.ToString()))!;
            stored.DisabledAt = DateTimeOffset.UtcNow;
            return await users.UpdateAsync(stored);
        });
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{administrator.Id}/enable");

        Assert.Equal(UserAdminService.Protected.Code, await AdminApi.ProblemCodeAsync(response));
        Assert.NotNull((await FindUserAsync(administrator.Id))!.DisabledAt);
    }

    // A refusal there would list the tenant's administrators without changing anyone.
    [Fact]
    public async Task Enabling_an_active_user_answers_the_same_for_administrators()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        foreach (var id in new[] { administrator.Id, user.Id })
        {
            var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{id}/enable");
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }
    }

    [Fact]
    public async Task A_given_id_taken_in_another_tenant_is_refused_without_saying_where()
    {
        var other = await factory.CreateTenantAsync();
        var theirs = await factory.CreateUserAsync(other);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email = $"{TestData.Unique("given")}@example.test", id = theirs.Id });

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        Assert.Equal(UserAdminService.IdTaken.Code, await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task Of_simultaneous_creations_of_one_email_one_succeeds_and_the_others_conflict()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        var email = $"{TestData.Unique("race")}@example.test";
        using var browser = factory.CreateBrowser();

        var responses = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
            AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users", new { email })));

        Assert.Single(responses, response => response.StatusCode == HttpStatusCode.Created);
        Assert.All(responses.Where(response => response.StatusCode != HttpStatusCode.Created),
            response => Assert.Equal(HttpStatusCode.Conflict, response.StatusCode));
    }

    [Fact]
    public async Task A_service_token_gets_no_user_at_userinfo()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();
        var request = new HttpRequestMessage(HttpMethod.Get, factory.Tenant.Url("connect/userinfo"));
        request.Headers.Authorization = new("Bearer", token);

        var response = await browser.Http.SendAsync(request, Cancellation);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task An_enabled_user_signs_in_again()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/disable");

        var enabled = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/enable");

        Assert.Equal(HttpStatusCode.NoContent, enabled.StatusCode);
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task A_user_s_sessions_are_listed_and_ended()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);

        var listed = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{user.Id}/sessions"));
        var ended = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/sessions/end");

        var session = Assert.Single(listed.GetProperty("items").EnumerateArray());
        Assert.Equal("pwd", Assert.Single(session.GetProperty("authenticationMethods").EnumerateArray()).GetString());
        Assert.Equal(HttpStatusCode.NoContent, ended.StatusCode);
        Assert.Empty(await SessionsOfAsync(user));
        var account = await browser.GetAsync(factory.Tenant.Url("Auth"));
        Assert.Equal(HttpStatusCode.Redirect, account.StatusCode);
    }

    [Fact]
    public async Task An_api_scope_can_t_name_the_admin_api()
    {
        var named = await factory.UseAsync<ScopeService, AdminResult<string>>(factory.Tenant, scopes =>
            scopes.CreateAsync(new ScopeInput(AdminScopes.Audience, null, null, []), Cancellation));
        var resource = await factory.UseAsync<ScopeService, AdminResult<string>>(factory.Tenant, scopes =>
            scopes.CreateAsync(new ScopeInput(TestData.Unique("api"), null, null, [AdminScopes.Audience]), Cancellation));
        var prefixed = await factory.UseAsync<ScopeService, AdminResult<string>>(factory.Tenant, scopes =>
            scopes.CreateAsync(new ScopeInput($"{AdminScopes.Prefix}{Guid.NewGuid():N}", null, null, []), Cancellation));

        Assert.False(named.Succeeded);
        Assert.False(resource.Succeeded);
        Assert.False(prefixed.Succeeded);
    }

    private async Task<string> ServiceTokenAsync(TestTenant tenant, string scope)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scope);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, scope);
    }

    private Task<User?> FindUserAsync(Guid id) =>
        factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindAsync(id));

    private Task<IReadOnlyList<Session>> SessionsOfAsync(User user) =>
        factory.UseAsync<SessionService, IReadOnlyList<Session>>(factory.Tenant, sessions => sessions.ListActiveAsync(user.Id, Cancellation));
}
