using System.Globalization;
using System.Net;
using System.Text.Json;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>What the server records about sign-ins and changes, and who it says did them (ADR-0006).</summary>
public sealed partial class AuditTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_sign_in_is_recorded_with_its_session_methods_and_address()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        var signedIn = Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.UserSignedIn);
        Assert.Equal((AuditOutcomes.Success, null), (signedIn.Outcome, signedIn.Reason));
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (signedIn.ActorType, signedIn.ActorId));
        Assert.Equal(AuthServerFactory.ClientAddress, signedIn.IpAddress);
        var session = Assert.Single(await factory.UseAsync<AuthServerDbContext, List<Session>>(factory.Tenant, db =>
            db.Sessions.AsNoTracking().Where(s => s.UserId == user.Id).ToListAsync(Cancellation)));
        Assert.Equal(
            new Dictionary<string, string> { ["session_id"] = session.Id.ToString(), ["amr"] = "pwd" },
            AuditService.DataOf(signedIn));
    }

    [Fact]
    public async Task A_wrong_password_is_recorded_against_the_account_by_an_anonymous_actor()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await SignInAsync(browser, factory.Tenant, user.Email!, "Wrong-Passw0rd");

        var failed = Assert.Single(await EventsAboutAsync(user));
        Assert.Equal(
            (AuditActions.UserSignInFailed, AuditOutcomes.Failure, AuditReasons.WrongPassword, AuditActorTypes.Anonymous, (string?)null),
            (failed.Action, failed.Outcome, failed.Reason, failed.ActorType, failed.ActorId));
        Assert.Equal(AuthServerFactory.ClientAddress, failed.IpAddress);
    }

    // The owner's decision (ADR-0006): what someone typed for an account that doesn't exist is often a real user's mistyped
    // address, or their password typed in the wrong field.
    [Fact]
    public async Task A_sign_in_with_an_unknown_email_records_nothing_that_was_typed()
    {
        var tenant = await factory.CreateTenantAsync();
        var email = $"{TestData.Unique("nobody")}@example.test";
        const string password = "Typed-Passw0rd";
        using var browser = factory.CreateBrowser();

        await SignInAsync(browser, tenant, email, password);

        var failed = Assert.Single(await factory.AuditEventsAsync(tenant, e => true));
        Assert.Equal((AuditActions.UserSignInFailed, AuditReasons.UnknownAccount), (failed.Action, failed.Reason));
        Assert.Equal((AuditActorTypes.Anonymous, null, null, null), (failed.ActorType, failed.ActorId, failed.SubjectType, failed.SubjectId));
        Assert.Null(failed.Data);
        Assert.All(
            new[] { failed.Action, failed.Reason, failed.ClientId },
            value => Assert.DoesNotContain(email.Split('@')[0], value ?? string.Empty, StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task The_attempt_that_locks_an_account_and_those_after_it_are_recorded(bool emailConfirmed)
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed);
        using var browser = factory.CreateBrowser();

        for (var attempt = 0; attempt < 5; attempt++)
            await SignInAsync(browser, factory.Tenant, user.Email!, "Wrong-Passw0rd");
        await SignInAsync(browser, factory.Tenant, user.Email!, TestData.Password);

        // One request after another, so their times give their order.
        var events = await EventsAboutAsync(user);
        Assert.Equal(
            [.. Enumerable.Repeat(AuditReasons.WrongPassword, 5), AuditReasons.LockedOut],
            events.Where(e => e.Action == AuditActions.UserSignInFailed).OrderBy(e => e.OccurredAt).Select(e => e.Reason));
        Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        Assert.DoesNotContain(events, e => e.Action == AuditActions.UserSignedIn);
    }

    [Theory]
    [InlineData(true, AuditReasons.Disabled)]
    [InlineData(false, AuditReasons.EmailUnconfirmed)]
    public async Task A_refused_account_is_recorded_with_why(bool disabled, string reason)
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: disabled);
        if (disabled)
            await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
            {
                await users.DisableAsync((await users.FindAsync(user.Id))!, Cancellation);
                return true;
            });
        using var browser = factory.CreateBrowser();

        await SignInAsync(browser, factory.Tenant, user.Email!, TestData.Password);

        var failed = Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal(reason, failed.Reason);
    }

    [Fact]
    public async Task Signing_out_is_recorded_with_the_session_it_ended()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);

        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));

        var events = await EventsAboutAsync(user);
        var signedIn = Assert.Single(events, e => e.Action == AuditActions.UserSignedIn);
        var signedOut = Assert.Single(events, e => e.Action == AuditActions.UserSignedOut);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString()), (signedOut.ActorType, signedOut.ActorId));
        Assert.Equal(AuditService.DataOf(signedIn)["session_id"], AuditService.DataOf(signedOut)["session_id"]);
    }

    [Fact]
    public async Task A_sign_in_to_an_app_is_recorded_with_the_client_and_its_scopes()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await Oidc.SignInAndGetCodeAsync(browser, client, "openid profile", Pkce.Create(), user.Email!, TestData.Password);

        var events = await EventsAboutAsync(user);
        var granted = Assert.Single(events, e => e.Action == AuditActions.AuthorizationGranted);
        Assert.Equal((AuditActorTypes.User, user.Id.ToString(), client.ClientId), (granted.ActorType, granted.ActorId, granted.ClientId));
        var data = AuditService.DataOf(granted);
        Assert.Equal("openid profile", data["scopes"]);
        Assert.Equal(AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.UserSignedIn))["session_id"], data["session_id"]);
    }

    [Fact]
    public async Task Revoking_a_refresh_token_is_recorded_as_the_end_of_its_grant()
    {
        var (client, user, tokens) = await SignInToAppAsync();
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, client, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        var revoked = Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.AuthorizationRevoked);
        Assert.Equal((AuditActorTypes.Client, client.ClientId, client.ClientId), (revoked.ActorType, revoked.ActorId, revoked.ClientId));
    }

    [Fact]
    public async Task Revoking_an_access_token_is_recorded_with_whose_it_was()
    {
        var (client, user, tokens) = await SignInToAppAsync();
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();
        var serviceToken = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersRead);

        using var userRevoke = await Oidc.RevokeAsync(browser.Http, client, tokens.AccessToken);
        using var serviceRevoke = await Oidc.RevokeAsync(browser.Http, service, serviceToken);

        Assert.Equal((HttpStatusCode.OK, HttpStatusCode.OK), (userRevoke.StatusCode, serviceRevoke.StatusCode));
        var usersToken = Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.TokenRevoked);
        Assert.Equal((AuditActorTypes.Client, client.ClientId), (usersToken.ActorType, usersToken.ActorId));
        // A client's own token, from client credentials: the client is its subject.
        var servicesToken = Assert.Single(
            await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.Client(service.ClientId)), e => e.Action == AuditActions.TokenRevoked);
        Assert.Equal((AuditActorTypes.Client, service.ClientId), (servicesToken.ActorType, servicesToken.ActorId));
    }

    [Fact]
    public async Task A_token_the_server_refuses_to_revoke_records_nothing()
    {
        var (_, user, tokens) = await SignInToAppAsync();
        var other = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        using var browser = factory.CreateBrowser();

        using var revoke = await Oidc.RevokeAsync(browser.Http, other, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, revoke.StatusCode);
        Assert.DoesNotContain(await EventsAboutAsync(user), e => e.Action is AuditActions.AuthorizationRevoked or AuditActions.TokenRevoked);
        Assert.Empty(await factory.AuditEventsAsync(factory.Tenant, e => e.ActorId == other.ClientId));
    }

    [Fact]
    public async Task Admin_api_changes_name_the_service_client_that_made_them()
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);
        var email = $"{TestData.Unique("api")}@example.test";

        var created = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users", new { email });
        var userId = (await AdminApi.ReadJsonAsync(created)).GetProperty("id").GetGuid();
        foreach (var (method, path, body) in new (HttpMethod, string, object?)[]
        {
            (HttpMethod.Post, $"users/{userId}/action-email", new { actions = new[] { UserActions.VerifyEmail, UserActions.SetPassword } }),
            (HttpMethod.Post, $"users/{userId}/sessions/end", null),
            (HttpMethod.Post, $"users/{userId}/disable", null),
            (HttpMethod.Post, $"users/{userId}/disable", null),
            (HttpMethod.Post, $"users/{userId}/enable", null),
        })
        {
            using var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, method, path, body);
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
        }

        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(userId));
        Assert.Equal(
            [
                AuditActions.UserCreated, AuditActions.UserDisabled, AuditActions.UserEnabled, AuditActions.UserLinkIssued,
                AuditActions.UserSessionsEnded, AuditActions.UserSessionsEnded, AuditActions.UserSessionsEnded,
            ],
            events.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.All(events, e => Assert.Equal((AuditActorTypes.Client, service.ClientId), (e.ActorType, e.ActorId)));
        Assert.All(events, e => Assert.Equal(AuthServerFactory.ClientAddress, e.IpAddress));
        Assert.Equal(
            [SessionEndCauses.Administrator, SessionEndCauses.Disabled, SessionEndCauses.Disabled],
            events.Where(e => e.Action == AuditActions.UserSessionsEnded).Select(e => AuditService.DataOf(e)["cause"]).Order(StringComparer.Ordinal));
        Assert.Equal("invitation", AuditService.DataOf(Assert.Single(events, e => e.Action == AuditActions.UserLinkIssued))["purpose"]);
        Assert.DoesNotContain(events, e => e.Data?.Contains(email, StringComparison.OrdinalIgnoreCase) == true);
    }

    [Fact]
    public async Task A_used_link_is_recorded_as_its_user_s_own_action()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);
        using var sent = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email",
            new { actions = new[] { UserActions.VerifyEmail, UserActions.SetPassword } });
        Assert.Equal(HttpStatusCode.NoContent, sent.StatusCode);

        var used = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(factory.LinkSentTo(user.Email!))), ("Input.Password", "another phrase entirely"), ("Input.ConfirmPassword", "another phrase entirely"));
        Assert.Contains("Password set", await used.Content.ReadAsStringAsync(Cancellation));

        var events = await EventsAboutAsync(user);
        var byUser = events.Where(e => e.ActorType == AuditActorTypes.User).ToList();
        Assert.All(byUser, e => Assert.Equal(user.Id.ToString(), e.ActorId));
        Assert.Equal(
            [AuditActions.UserEmailVerified, AuditActions.UserPasswordSet, AuditActions.UserSessionsEnded],
            byUser.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.Equal(SessionEndCauses.PasswordSet, AuditService.DataOf(Assert.Single(byUser, e => e.Action == AuditActions.UserSessionsEnded))["cause"]);
    }

    [Fact]
    public async Task Registration_is_recorded_as_the_new_user_s_own_action()
    {
        var email = $"{TestData.Unique("registered")}@example.test";
        using var browser = factory.CreateBrowser();

        var registered = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Register"),
            ("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"), ("Input.Email", email));

        Assert.Contains("Check your email", await registered.Content.ReadAsStringAsync(Cancellation));
        var user = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
        var events = await EventsAboutAsync(user!);
        Assert.Equal([AuditActions.UserLinkIssued, AuditActions.UserRegistered], events.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.All(events, e => Assert.Equal((AuditActorTypes.User, user!.Id.ToString()), (e.ActorType, e.ActorId)));
    }

    [Fact]
    public async Task Console_changes_name_the_administrator_who_made_them()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var clientId = TestData.Unique("console");

        await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Clients/Create"),
            ("Input.ClientId", clientId), ("Input.DisplayName", "Console app"), ("Input.Type", nameof(ClientType.Public)),
            ("Input.RedirectUris", $"https://{clientId}.test/callback"));
        await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Admin/Users"),
            factory.Tenant.Url($"Auth/Admin/Users?handler=EndSessions&userId={user.Id}"));

        var clientCreated = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.Client(clientId)));
        var sessionsEnded = Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.UserSessionsEnded);
        Assert.Equal(AuditActions.ClientCreated, clientCreated.Action);
        Assert.Equal("public", AuditService.DataOf(clientCreated)["type"]);
        Assert.All(new[] { clientCreated, sessionsEnded }, e => Assert.Equal((AuditActorTypes.User, administrator.Id.ToString()), (e.ActorType, e.ActorId)));
    }

    [Fact]
    public async Task A_new_tenant_is_recorded_in_the_operators_tenant_and_its_first_administrator_names_the_operator()
    {
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var operatorId = (await factory.UseAsync<UserAdminService, User?>(factory.System, users => users.FindByEmailAsync(AuthServerFactory.AdminEmail)))!.Id;
        var slug = $"t{Guid.NewGuid():N}"[..20];
        var email = $"{TestData.Unique("first")}@example.test";

        await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Audited tenant"), ("Input.SignUp", "Closed"), ("Input.AdministratorEmail", email));

        var tenant = await factory.FindTenantAsync(slug);
        var created = Assert.Single(await factory.AuditEventsAboutAsync(factory.System, AuditSubject.Tenant(tenant.Id)));
        Assert.Equal((AuditActions.TenantCreated, AuditActorTypes.User, operatorId.ToString()), (created.Action, created.ActorType, created.ActorId));
        Assert.Equal(AuthServerFactory.ClientAddress, created.IpAddress);
        var inTenant = await factory.AuditEventsAsync(tenant, e => true);
        Assert.Equal([AuditActions.UserCreated, AuditActions.UserLinkIssued], inTenant.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.All(inTenant, e => Assert.Equal((AuditActorTypes.Operator, operatorId.ToString()), (e.ActorType, e.ActorId)));
        // The operator's address is the operators' business, not the new tenant's.
        Assert.All(inTenant, e => Assert.Null(e.IpAddress));
    }

    // AuthServer's administrator flag never leaves the server (ADR-0004), and the admin API reads events.
    [Fact]
    public async Task Audit_events_never_say_who_administers_the_tenant()
    {
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.System, AuthServerFactory.AdminEmail, AuthServerFactory.AdminPassword);
        var slug = $"t{Guid.NewGuid():N}"[..20];
        await browser.SubmitFormAsync(factory.System.Url("Auth/Admin/Tenants/Create"),
            ("Input.Slug", slug), ("Input.DisplayName", "Audited tenant"), ("Input.SignUp", "Closed"),
            ("Input.AdministratorEmail", $"{TestData.Unique("first")}@example.test"));
        var tenant = await factory.FindTenantAsync(slug);

        using var response = await AdminApi.SendAsync(browser.Http, tenant, await AuditorTokenAsync(tenant, browser), HttpMethod.Get,
            $"audit-events?action={AuditActions.UserCreated}");

        var created = Assert.Single((await AdminApi.ReadJsonAsync(response)).GetProperty("items").EnumerateArray());
        Assert.Empty(created.GetProperty("data").EnumerateObject());
        Assert.Equal(JsonValueKind.Null, created.GetProperty("ipAddress").ValueKind);
    }

    // Setting a password must sign out whoever else has the account, even when the event can't be written afterwards.
    [Fact]
    public async Task A_password_set_ends_the_sessions_even_if_its_event_can_t_be_written()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var elsewhere = factory.CreateBrowser();
        await elsewhere.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        var token = await Oidc.ClientCredentialsAsync(elsewhere.Http, service, AdminScopes.UsersManage);
        using var sent = await AdminApi.SendAsync(elsewhere.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email",
            new { actions = new[] { UserActions.SetPassword } });
        Assert.Equal(HttpStatusCode.NoContent, sent.StatusCode);
        await using var failing = factory.WithWebHostBuilder(builder =>
            builder.ConfigureTestServices(services => services.AddScoped<IAuditStore, PasswordSetUnrecordable>()));
        using var browser = AuthServerFactory.CreateBrowser(failing);

        var used = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(factory.LinkSentTo(user.Email!))), ("Input.Password", "another phrase entirely"), ("Input.ConfirmPassword", "another phrase entirely"));

        Assert.Equal(HttpStatusCode.InternalServerError, used.StatusCode);
        Assert.Empty(await factory.UseAsync<AuthServerDbContext, List<Session>>(factory.Tenant, db =>
            db.Sessions.AsNoTracking().Where(s => s.UserId == user.Id).ToListAsync(Cancellation)));
        Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.UserSessionsEnded);
    }

    // Append-only (ADR-0006): not the server's role, and not even the database's superuser, who bypasses row-level security.
    [Theory]
    [InlineData("UPDATE auth.audit_events SET action = 'user.nothing_happened' WHERE subject_id = @subject")]
    [InlineData("DELETE FROM auth.audit_events WHERE subject_id = @subject")]
    [InlineData("TRUNCATE auth.audit_events")]
    public async Task Audit_events_can_t_be_changed_or_deleted(string sql)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        await using var connection = new NpgsqlConnection(factory.SuperuserConnectionString);
        await connection.OpenAsync(Cancellation);
        await using var command = new NpgsqlCommand(sql, connection);
        command.Parameters.AddWithValue("subject", user.Id.ToString());

        var refused = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync(Cancellation));

        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, refused.SqlState);
        Assert.Single(await EventsAboutAsync(user), e => e.Action == AuditActions.UserSignedIn);
    }

    [Fact]
    public async Task Reading_audit_events_needs_the_audit_scope()
    {
        var manager = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        var auditor = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.AuditRead);
        using var browser = factory.CreateBrowser();
        var managerToken = await Oidc.ClientCredentialsAsync(browser.Http, manager, AdminScopes.UsersManage);
        var auditorToken = await Oidc.ClientCredentialsAsync(browser.Http, auditor, AdminScopes.AuditRead);

        using var anonymous = await AdminApi.SendAsync(browser.Http, factory.Tenant, null, HttpMethod.Get, "audit-events");
        using var withoutScope = await AdminApi.SendAsync(browser.Http, factory.Tenant, managerToken, HttpMethod.Get, "audit-events");
        using var withScope = await AdminApi.SendAsync(browser.Http, factory.Tenant, auditorToken, HttpMethod.Get, "audit-events");

        Assert.Equal(
            (HttpStatusCode.Unauthorized, HttpStatusCode.Forbidden, HttpStatusCode.OK),
            (anonymous.StatusCode, withoutScope.StatusCode, withScope.StatusCode));
    }

    [Fact]
    public async Task Audit_events_are_read_newest_first_a_page_at_a_time()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        for (var round = 0; round < 2; round++)
        {
            await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
            await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Logout"));
        }

        var token = await AuditorTokenAsync(factory.Tenant, browser);
        var items = new List<JsonElement>();
        string? cursor = null;
        var pages = 0;
        do
        {
            using var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get,
                $"audit-events?userId={user.Id}&limit=3" + (cursor is null ? string.Empty : $"&cursor={cursor}"));
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            Assert.DoesNotContain(user.Email!, await response.Content.ReadAsStringAsync(Cancellation), StringComparison.OrdinalIgnoreCase);
            var page = await AdminApi.ReadJsonAsync(response);
            items.AddRange(page.GetProperty("items").EnumerateArray());
            cursor = page.GetProperty("next").GetString();
            pages++;
        }
        while (cursor is not null && pages < 10);

        Assert.Equal(2, pages);
        var ids = items.Select(item => item.GetProperty("id").GetString()!).ToList();
        Assert.Equal((await EventsAboutAsync(user)).Select(e => e.Id.ToString()).Order(StringComparer.Ordinal).Reverse(), ids);
        var first = items[0];
        Assert.Contains(first.GetProperty("action").GetString(), new[] { AuditActions.UserSignedIn, AuditActions.UserSignedOut });
        Assert.Equal("success", first.GetProperty("outcome").GetString());
        Assert.Equal(JsonValueKind.Null, first.GetProperty("reason").ValueKind);
        Assert.Equal(("user", user.Id.ToString()), (first.GetProperty("actor").GetProperty("type").GetString(), first.GetProperty("actor").GetProperty("id").GetString()));
        Assert.Equal(("user", user.Id.ToString()), (first.GetProperty("subject").GetProperty("type").GetString(), first.GetProperty("subject").GetProperty("id").GetString()));
        Assert.Equal(AuthServerFactory.ClientAddress.ToString(), first.GetProperty("ipAddress").GetString());
        Assert.True(first.GetProperty("data").TryGetProperty("session_id", out _));
    }

    [Fact]
    public async Task Audit_events_are_filtered_by_action_and_time()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await SignInAsync(browser, factory.Tenant, user.Email!, "Wrong-Passw0rd");
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var token = await AuditorTokenAsync(factory.Tenant, browser);

        async Task<List<JsonElement>> ReadAsync(string filter)
        {
            using var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"audit-events?userId={user.Id}&{filter}");
            Assert.Equal(HttpStatusCode.OK, response.StatusCode);
            return [.. (await AdminApi.ReadJsonAsync(response)).GetProperty("items").EnumerateArray()];
        }

        var failures = await ReadAsync($"action={AuditActions.UserSignInFailed}");
        Assert.Equal(AuditReasons.WrongPassword, Assert.Single(failures).GetProperty("reason").GetString());
        Assert.Equal(2, (await ReadAsync($"since={Since(TimeSpan.FromHours(-1))}")).Count);
        Assert.Empty(await ReadAsync($"since={Since(TimeSpan.FromDays(1))}"));
    }

    [Theory]
    [InlineData("cursor=abc")]
    [InlineData("userId=someone")]
    [InlineData("action=user.nothing_happened")]
    [InlineData("since=yesterday")]
    [InlineData("limit=0")]
    [InlineData("limit=201")]
    [InlineData("limit=-1")]
    public async Task Malformed_audit_queries_are_refused(string query)
    {
        using var browser = factory.CreateBrowser();
        var token = await AuditorTokenAsync(factory.Tenant, browser);

        using var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"audit-events?{query}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task A_tenant_reads_only_its_own_audit_events()
    {
        var other = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var token = await AuditorTokenAsync(other, browser);

        using var filtered = await AdminApi.SendAsync(browser.Http, other, token, HttpMethod.Get, $"audit-events?userId={user.Id}");
        using var all = await AdminApi.SendAsync(browser.Http, other, token, HttpMethod.Get, "audit-events?limit=200");

        Assert.Empty((await AdminApi.ReadJsonAsync(filtered)).GetProperty("items").EnumerateArray());
        Assert.DoesNotContain(user.Id.ToString(), await all.Content.ReadAsStringAsync(Cancellation), StringComparison.Ordinal);
    }

    [Fact]
    public async Task The_audit_page_shows_a_user_s_events_to_administrators_only()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var userBrowser = factory.CreateBrowser();
        await userBrowser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        using var administratorBrowser = factory.CreateBrowser();
        await administratorBrowser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var url = factory.Tenant.Url($"Auth/Admin/Audit?userId={user.Id}");

        var refused = await userBrowser.GetAsync(url);
        var shown = await administratorBrowser.GetAsync(url);

        Assert.Equal(HttpStatusCode.Redirect, refused.StatusCode);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(refused.Headers.Location!));
        Assert.Equal(HttpStatusCode.OK, shown.StatusCode);
        var page = await shown.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains($"Events about {user.Email}", page);
        Assert.Contains(AuditActions.UserSignedIn, page);
        // Users are linked by id: an email address never goes into a URL.
        Assert.Contains($"userId={user.Id}", page);
        Assert.DoesNotContain($"={user.Email}", page, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Uri.EscapeDataString(user.Email!), page, StringComparison.OrdinalIgnoreCase);
    }

    // The real store, except that it can't write a password set's event: the database failing at the worst moment.
    private sealed class PasswordSetUnrecordable(AuthServerDbContext db) : IAuditStore
    {
        private readonly AuditStore _store = new(db);

        public Task AddAsync(AuditEvent auditEvent, CancellationToken cancellationToken = default) =>
            auditEvent.Action == AuditActions.UserPasswordSet
                ? throw new InvalidOperationException("The audit store is unavailable.")
                : _store.AddAsync(auditEvent, cancellationToken);

        public Task<IReadOnlyList<AuditEvent>> ListAsync(AuditQuery query, CancellationToken cancellationToken = default) =>
            _store.ListAsync(query, cancellationToken);

        public Task<int> DeleteBeforeAsync(DateTimeOffset cutoff, int limit, CancellationToken cancellationToken = default) =>
            _store.DeleteBeforeAsync(cutoff, limit, cancellationToken);
    }

    private Task<List<AuditEvent>> EventsAboutAsync(User user) => factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));

    private async Task<(TestClient Client, User User, TokenSet Tokens)> SignInToAppAsync()
    {
        var scope = await factory.CreateApiScopeAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public, scope);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, $"openid offline_access {scope}", pkce, user.Email!, TestData.Password);
        return (client, user, await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce));
    }

    private async Task<string> AuditorTokenAsync(TestTenant tenant, TestBrowser browser) =>
        await Oidc.ClientCredentialsAsync(browser.Http, await factory.CreateServiceClientAsync(tenant, AdminScopes.AuditRead), AdminScopes.AuditRead);

    private static string Since(TimeSpan fromNow) =>
        (DateTimeOffset.UtcNow + fromNow).ToString("yyyy-MM-ddTHH:mm:ssZ", CultureInfo.InvariantCulture);

    private static Task<HttpResponseMessage> SignInAsync(TestBrowser browser, TestTenant tenant, string email, string password) =>
        browser.SubmitFormAsync(tenant.Url("Auth/Account/Login"), ("Input.Email", email), ("Input.Password", password));
}
