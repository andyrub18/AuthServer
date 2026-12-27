using System.Net;
using System.Security.Claims;
using System.Text;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The admin API's user search, changes and erasure (ADR-0007): terms in the body, merge patches, and an erased user's id kept but their
/// data gone.
/// </summary>
public sealed class AdminApiUsersTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_search_matches_the_email_and_names_in_any_case()
    {
        var marker = Guid.NewGuid().ToString("N")[..12];
        var byEmail = await factory.CreateUserAsync(factory.Tenant, email: $"{marker}-mail@example.test");
        var byName = await CreateUserNamedAsync("Grace", $"Hopper{marker}");
        await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var found = await SearchAsync(browser, token, new { query = marker.ToUpperInvariant() });
        var foundByName = await SearchAsync(browser, token, new { query = $"hopper{marker}" });
        var foundByAddress = await SearchAsync(browser, token, new { query = byEmail.Email });

        Assert.Equal([byEmail.Id, byName.Id], IdsOf(found));
        Assert.Equal([byName.Id], IdsOf(foundByName));
        Assert.Equal([byEmail.Id], IdsOf(foundByAddress));
        Assert.False(factory.Logs.Contains(byEmail.Email!), "A search term reached the logs.");
    }

    [Fact]
    public async Task A_search_filters_by_status()
    {
        var marker = Guid.NewGuid().ToString("N")[..12];
        var active = await CreateUserNamedAsync("Active", marker);
        var disabled = await CreateUserNamedAsync("Disabled", marker);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var invited = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email = $"{TestData.Unique("invited")}@example.test", lastName = marker }));
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{disabled.Id}/disable");

        Assert.Equal([active.Id], IdsOf(await SearchAsync(browser, token, new { query = marker, status = "active" })));
        Assert.Equal([disabled.Id], IdsOf(await SearchAsync(browser, token, new { query = marker, status = "disabled" })));
        Assert.Equal([invited.GetProperty("id").GetGuid()], IdsOf(await SearchAsync(browser, token, new { query = marker, status = "invited" })));
    }

    [Fact]
    public async Task A_search_pages_oldest_first_with_a_cursor()
    {
        var marker = Guid.NewGuid().ToString("N")[..12];
        var users = new List<User>();
        for (var i = 0; i < 3; i++)
            users.Add(await CreateUserNamedAsync($"Page{i}", marker));
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var first = await SearchAsync(browser, token, new { query = marker, limit = 2 });
        var second = await SearchAsync(browser, token, new { query = marker, limit = 2, cursor = first.GetProperty("next").GetGuid() });

        Assert.Equal([users[0].Id, users[1].Id], IdsOf(first));
        Assert.Equal([users[2].Id], IdsOf(second));
        Assert.Equal(JsonValueKind.Null, second.GetProperty("next").ValueKind);
    }

    [Theory]
    [InlineData("{\"query\":\"" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "\"}")]
    [InlineData("{\"limit\":0}")]
    [InlineData("{\"limit\":201}")]
    [InlineData("{\"status\":\"locked\"}")]
    [InlineData("{\"sort\":\"email\"}")]
    public async Task An_invalid_search_answers_400(string json)
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/search",
            new StringContent(json, Encoding.UTF8, "application/json"));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
    }

    [Fact]
    public async Task A_search_needs_a_users_scope()
    {
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.AuditRead);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/search", new { });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task A_patch_changes_only_the_members_it_sends_and_null_clears_them()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var renamed = await PatchAsync(browser, token, user.Id, "{\"firstName\":\"Grace\"}");
        var cleared = await PatchAsync(browser, token, user.Id, "{\"lastName\":null,\"language\":\"fr\"}");

        Assert.Equal(HttpStatusCode.OK, renamed.StatusCode);
        var afterRename = await AdminApi.ReadJsonAsync(renamed);
        Assert.Equal(("Grace", "Lovelace"), (afterRename.GetProperty("firstName").GetString(), afterRename.GetProperty("lastName").GetString()));
        var afterClear = await AdminApi.ReadJsonAsync(cleared);
        Assert.Equal(("Grace", "", "fr"),
            (afterClear.GetProperty("firstName").GetString(), afterClear.GetProperty("lastName").GetString(), afterClear.GetProperty("language").GetString()));
        Assert.Equal(user.Email, afterClear.GetProperty("email").GetString());
        var updates = await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.UserUpdated && e.SubjectType == AuditSubjectTypes.User && e.SubjectId == user.Id.ToString());
        Assert.Equal(["first_name", "last_name language"],
            updates.OrderBy(e => e.OccurredAt).Select(e => AuditService.DataOf(e)["fields"]));
    }

    [Fact]
    public async Task A_patch_is_accepted_as_a_merge_patch_document()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await PatchAsync(browser, token, user.Id, "{\"firstName\":\"Grace\"}", "application/merge-patch+json");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("{\"email\":null}")]
    [InlineData("{\"mfaRequired\":null}")]
    [InlineData("{\"mfaRequired\":\"yes\"}")]
    [InlineData("{\"emailVerified\":true}")]
    [InlineData("{\"firstName\":\"" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "\"}")]
    [InlineData("{\"language\":\"french\"}")]
    [InlineData("{\"email\":\"not-an-address\"}")]
    public async Task An_invalid_patch_answers_400_and_changes_nothing(string json)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await PatchAsync(browser, token, user.Id, json);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        var stored = await FindUserAsync(user.Id);
        Assert.Equal((user.Email, "Ada", null, false), (stored!.Email, stored.FirstName, stored.Language, stored.MfaRequired));
    }

    [Fact]
    public async Task A_new_email_is_unverified_and_ends_the_user_s_sessions_and_tokens()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        var newEmail = $"{TestData.Unique("moved")}@example.test";

        var response = await PatchAsync(browser, token, user.Id, JsonSerializer.Serialize(new { email = newEmail }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await AdminApi.ReadJsonAsync(response);
        Assert.Equal((newEmail, false), (body.GetProperty("email").GetString(), body.GetProperty("emailVerified").GetBoolean()));
        var stored = await FindUserAsync(user.Id);
        Assert.Equal(newEmail, stored!.UserName);
        Assert.NotEqual(user.SecurityStamp, stored.SecurityStamp);
        Assert.Empty(await factory.UseAsync<SessionService, IReadOnlyList<Session>>(factory.Tenant, sessions => sessions.ListActiveAsync(user.Id, Cancellation)));
        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        var ended = Assert.Single(await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.UserSessionsEnded && e.SubjectId == user.Id.ToString()));
        Assert.Equal(SessionEndCauses.EmailChanged, AuditService.DataOf(ended)["cause"]);
        Assert.Equal("email", AuditService.DataOf(Assert.Single(await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.UserUpdated && e.SubjectId == user.Id.ToString())))["fields"]);
        Assert.False(factory.Logs.Contains(newEmail), "The new address reached the logs.");
    }

    [Fact]
    public async Task A_user_with_a_new_email_signs_in_only_after_verifying_it()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var newEmail = $"{TestData.Unique("moved")}@example.test";
        await PatchAsync(browser, token, user.Id, JsonSerializer.Serialize(new { email = newEmail }));

        var before = await SignInAsync(newEmail);
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email", new { actions = new[] { "verify_email" } });
        await UseLinkAsync(browser, factory.LinkSentTo(newEmail));
        var after = await SignInAsync(newEmail);
        var withOld = await SignInAsync(user.Email!);

        Assert.Contains("Confirm your email address", await before.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(HttpStatusCode.Redirect, after.StatusCode);
        Assert.Contains("Invalid email or password.", await withOld.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task A_new_email_voids_the_links_sent_before()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email", new { actions = new[] { "set_password" } });
        var earlier = factory.LinkSentTo(user.Email!);

        await PatchAsync(browser, token, user.Id, JsonSerializer.Serialize(new { email = $"{TestData.Unique("moved")}@example.test" }));
        var used = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(earlier)), ("Input.Password", "another phrase entirely"), ("Input.ConfirmPassword", "another phrase entirely"));

        Assert.Contains(Core.ActionTokens.ActionTokenService.InvalidLink, await used.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task The_same_email_in_another_case_changes_nothing()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await PatchAsync(browser, token, user.Id, JsonSerializer.Serialize(new { email = user.Email!.ToUpperInvariant() }));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var stored = await FindUserAsync(user.Id);
        Assert.Equal((user.Email, true, user.SecurityStamp), (stored!.Email, stored.EmailConfirmed, stored.SecurityStamp));
        Assert.Empty(await factory.AuditEventsAsync(factory.Tenant, e => e.Action == AuditActions.UserUpdated && e.SubjectId == user.Id.ToString()));
    }

    [Fact]
    public async Task Another_user_s_email_answers_409_with_their_id()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var other = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var response = await PatchAsync(browser, token, user.Id, JsonSerializer.Serialize(new { email = other.Email, firstName = "Grace" }));

        Assert.Equal(HttpStatusCode.Conflict, response.StatusCode);
        var problem = await AdminApi.ReadJsonAsync(response);
        Assert.Equal(("user.email_taken", other.Id), (problem.GetProperty("code").GetString(), problem.GetProperty("userId").GetGuid()));
        var stored = await FindUserAsync(user.Id);
        Assert.Equal((user.Email, "Ada"), (stored!.Email, stored.FirstName));
    }

    [Fact]
    public async Task Erasing_a_user_wipes_their_data_and_everything_they_held()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/action-email", new { actions = new[] { "verify_email" } });
        await browser.TypePasswordAsync(factory.Tenant, user.Email!, "Not-my-Passw0rd");
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);

        var erased = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{user.Id}");

        Assert.Equal(HttpStatusCode.NoContent, erased.StatusCode);
        var row = await factory.UseAsync<AuthServerDbContext, User>(factory.Tenant, db =>
            db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter]).AsNoTracking().SingleAsync(u => u.Id == user.Id, Cancellation));
        Assert.All([row.Email, row.NormalizedEmail, row.UserName, row.NormalizedUserName, row.PasswordHash, row.Language], Assert.Null);
        Assert.Equal(("", "", false), (row.FirstName, row.LastName, row.EmailConfirmed));
        Assert.Equal((0, 0, false), (row.FailedPasswords, row.AccessFailedCount, row.MfaRequired));
        Assert.NotNull(row.DeletedAt);
        Assert.NotEqual(user.SecurityStamp, row.SecurityStamp);
        Assert.Empty(await factory.TokenStatusesAsync(factory.Tenant, user.Id));
        Assert.Empty(await factory.GrantStatusesAsync(factory.Tenant, user.Id, OpenIddictConstants.AuthorizationTypes.AdHoc));
        Assert.Equal(0, await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db =>
            db.ActionTokens.CountAsync(t => t.UserId == user.Id, Cancellation)));
        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Equal(HttpStatusCode.BadRequest, refresh.StatusCode);
        var deleted = Assert.Single(await factory.AuditEventsAsync(factory.Tenant, e => e.Action == AuditActions.UserDeleted && e.SubjectId == user.Id.ToString()));
        Assert.Equal(AuditActorTypes.Client, deleted.ActorType);
    }

    [Fact]
    public async Task Erasing_a_user_deletes_their_claims_logins_identity_tokens_and_consent()
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
        {
            var users = services.GetRequiredService<UserManager<User>>();
            var stored = (await users.FindByIdAsync(user.Id.ToString()))!;
            Assert.True((await users.AddClaimAsync(stored, new Claim("nickname", "Sam"))).Succeeded);
            Assert.True((await users.AddLoginAsync(stored, new UserLoginInfo("upstream", TestData.Unique("key"), "Upstream"))).Succeeded);
            Assert.True((await users.SetAuthenticationTokenAsync(stored, "upstream", "refresh", "an-upstream-token")).Succeeded);
            var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
            var descriptor = new OpenIddictAuthorizationDescriptor
            {
                ApplicationId = await applications.GetIdAsync((await applications.FindByClientIdAsync(client.ClientId, Cancellation))!, Cancellation),
                CreationDate = TimeProvider.System.GetUtcNow(),
                Status = OpenIddictConstants.Statuses.Valid,
                Subject = user.Id.ToString(),
                Type = OpenIddictConstants.AuthorizationTypes.Permanent,
            };
            await services.GetRequiredService<IOpenIddictAuthorizationManager>().CreateAsync(descriptor, Cancellation);
            return true;
        });
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var erased = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{user.Id}");

        Assert.Equal(HttpStatusCode.NoContent, erased.StatusCode);
        var left = await factory.UseAsync<AuthServerDbContext, int[]>(factory.Tenant, async db =>
        [
            await db.UserClaims.CountAsync(c => c.UserId == user.Id, Cancellation),
            await db.UserLogins.CountAsync(l => l.UserId == user.Id, Cancellation),
            await db.UserTokens.CountAsync(t => t.UserId == user.Id, Cancellation),
        ]);
        Assert.Equal([0, 0, 0], left);
        Assert.Empty(await factory.GrantStatusesAsync(factory.Tenant, user.Id, OpenIddictConstants.AuthorizationTypes.Permanent));
    }

    [Fact]
    public async Task The_erasure_store_deletes_the_sessions_left_with_the_row()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.UseAsync<IServiceProvider, bool>(factory.Tenant, async services =>
        {
            var stored = (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!;
            await services.GetRequiredService<SessionService>().StartAsync(stored, ["pwd"], Cancellation);
            return true;
        });

        var wiped = await factory.UseAsync<IUserErasureStore, bool>(factory.Tenant, erasure =>
            erasure.EraseAsync(user.Id, TimeProvider.System.GetUtcNow(), Cancellation));

        Assert.True(wiped);
        Assert.Equal(0, await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db =>
            db.Sessions.CountAsync(s => s.UserId == user.Id, Cancellation)));
        Assert.False(await factory.UseAsync<IUserErasureStore, bool>(factory.Tenant, erasure =>
            erasure.EraseAsync(user.Id, TimeProvider.System.GetUtcNow(), Cancellation)));
    }

    [Fact]
    public async Task An_erased_user_is_gone_from_every_answer()
    {
        var marker = Guid.NewGuid().ToString("N")[..12];
        var user = await CreateUserNamedAsync("Erased", marker);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{user.Id}");

        var read = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Get, $"users/{user.Id}");
        var patch = await PatchAsync(browser, token, user.Id, "{\"firstName\":\"Back\"}");
        var again = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{user.Id}");
        var lookup = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/lookup", new { email = user.Email }));
        var signIn = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(read));
        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(patch));
        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(again));
        Assert.Empty(IdsOf(await SearchAsync(browser, token, new { query = marker })));
        Assert.Equal(0, lookup.GetProperty("items").GetArrayLength());
        Assert.Contains("Invalid email or password.", await signIn.Content.ReadAsStringAsync(Cancellation));
    }

    [Fact]
    public async Task An_erased_user_s_id_stays_taken_and_their_email_is_free()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{user.Id}");

        var sameId = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users",
            new { email = $"{TestData.Unique("new")}@example.test", id = user.Id });
        var sameEmail = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users", new { email = user.Email });

        Assert.Equal(HttpStatusCode.Conflict, sameId.StatusCode);
        Assert.Equal("user.id_taken", await AdminApi.ProblemCodeAsync(sameId));
        Assert.Equal(HttpStatusCode.Created, sameEmail.StatusCode);
        Assert.NotEqual(user.Id, (await AdminApi.ReadJsonAsync(sameEmail)).GetProperty("id").GetGuid());
    }

    [Fact]
    public async Task The_admin_api_neither_changes_nor_erases_authserver_s_administrators()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var patch = await PatchAsync(browser, token, administrator.Id, "{\"firstName\":\"Mallory\"}");
        var requirement = await PatchAsync(browser, token, administrator.Id, "{\"mfaRequired\":true}");
        var delete = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{administrator.Id}");

        Assert.Equal("user.protected", await AdminApi.ProblemCodeAsync(patch));
        Assert.Equal("user.protected", await AdminApi.ProblemCodeAsync(requirement));
        await factory.RequireMfaOfAsync(factory.Tenant, administrator.Id);
        Assert.Equal("user.protected", await AdminApi.ProblemCodeAsync(await PatchAsync(browser, token, administrator.Id, "{\"mfaRequired\":false}")));
        Assert.Equal("user.protected", await AdminApi.ProblemCodeAsync(delete));
        var stored = await FindUserAsync(administrator.Id);
        Assert.Equal(("Ada", true), (stored!.FirstName, stored.MfaRequired));
    }

    [Fact]
    public async Task Changing_and_erasing_need_the_manage_scope()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var patch = await PatchAsync(browser, token, user.Id, "{\"firstName\":\"Mallory\"}");
        var delete = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{user.Id}");

        Assert.Equal(HttpStatusCode.Forbidden, patch.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, delete.StatusCode);
        Assert.NotNull(await FindUserAsync(user.Id));
    }

    [Fact]
    public async Task Another_tenant_s_users_are_neither_found_changed_nor_erased()
    {
        var other = await factory.CreateTenantAsync();
        var theirs = await factory.CreateUserAsync(other);
        var token = await ServiceTokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var patch = await PatchAsync(browser, token, theirs.Id, "{\"firstName\":\"Mallory\"}");
        var delete = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Delete, $"users/{theirs.Id}");
        var search = await SearchAsync(browser, token, new { query = theirs.Email });

        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(patch));
        Assert.Equal("user.not_found", await AdminApi.ProblemCodeAsync(delete));
        Assert.Empty(IdsOf(search));
        var stored = await factory.UseAsync<UserAdminService, User?>(other, users => users.FindAsync(theirs.Id));
        Assert.Equal("Ada", stored!.FirstName);
    }

    private async Task<User> CreateUserNamedAsync(string firstName, string lastName)
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var result = await factory.UseAsync<UserAdminService, Core.AdminResult<User>>(factory.Tenant, async users =>
            await users.UpdateAsync((await users.FindAsync(user.Id))!, new UserChanges(FirstName: firstName, LastName: lastName), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return result.Value!;
    }

    private async Task<HttpResponseMessage> SignInAsync(string email)
    {
        using var browser = factory.CreateBrowser();
        return await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"), ("Input.Email", email), ("Input.Password", TestData.Password));
    }

    private Task<HttpResponseMessage> UseLinkAsync(TestBrowser browser, string link) =>
        browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"), ("Token", TestData.SecretOf(link)));

    private async Task<JsonElement> SearchAsync(TestBrowser browser, string token, object body)
    {
        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users/search", body);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await AdminApi.ReadJsonAsync(response);
    }

    private Task<HttpResponseMessage> PatchAsync(TestBrowser browser, string token, Guid id, string json, string mediaType = "application/json") =>
        AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Patch, $"users/{id}", new StringContent(json, Encoding.UTF8, mediaType));

    private static List<Guid> IdsOf(JsonElement page) =>
        [.. page.GetProperty("items").EnumerateArray().Select(item => item.GetProperty("id").GetGuid())];

    private async Task<string> ServiceTokenAsync(TestTenant tenant, string scope)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scope);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, scope);
    }

    private Task<User?> FindUserAsync(Guid id) =>
        factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindAsync(id));
}
