using System.Net;
using AuthServer.Core;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests;

/// <summary>What a tenant's directory may do to its users, and what it may not (ADR-0032).</summary>
public sealed class ScimUsersTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_new_user_gets_no_password_and_no_email_and_their_address_is_unproven()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var (email, userName, externalId) = ($"{TestData.Unique("user")}@example.test", TestData.Unique("Ada"), TestData.Unique("ext"));

        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, email, userName, externalId));

        var user = (await factory.StoredUserAsync(directory.Tenant, id))!;
        Assert.Equal((email, null, false, UserStatus.Invited, false), (user.Email, user.PasswordHash, user.EmailConfirmed, user.Status, user.IsAdministrator));
        Assert.Empty(factory.Emails.SentTo(email));
        var link = (await factory.LinkOfAsync(directory.Tenant, id))!;
        Assert.Equal((userName, externalId, false), (link.UserName, link.ExternalId, link.DisabledByDirectory));
        var created = Assert.Single(await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(id)));
        Assert.Equal((AuditActions.UserCreated, AuditActorTypes.Client, directory.Client.ClientId), (created.Action, created.ActorType, created.ActorId));
    }

    [Fact]
    public async Task A_provisioned_user_comes_in_through_the_tenants_provider_which_proves_their_address()
    {
        var directory = await factory.CreateDirectoryAsync();
        // createUsers stays off: only the people whom the directory made get in.
        var connection = await factory.ConnectAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        using var stranger = factory.CreateBrowser();
        var email = connection.NewEmail();
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, email));

        await browser.SignInWithProviderAsync(connection, connection.Person(email, null));
        var refused = await stranger.UseProviderAsync(connection, connection.Person(connection.NewEmail(), null));

        Assert.Equal((1, true), (await factory.SessionCountAsync(directory.Tenant, id), (await factory.StoredUserAsync(directory.Tenant, id))!.EmailConfirmed));
        await stranger.AssertNotSignedInAsync(connection, refused, "no_account");
    }

    [Fact]
    public async Task Disabling_a_user_ends_their_session_and_refresh_token_at_once()
    {
        var directory = await factory.CreateDirectoryAsync();
        var client = await factory.CreateClientAsync(directory.Tenant, ClientType.Public);
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        Assert.False(await directory.SetActiveAsync(browser.Http, user.Id, false));

        Assert.Equal(0, await factory.SessionCountAsync(directory.Tenant, user.Id));
        var authorize = await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), prompt: "none"));
        Assert.Equal("login_required", Oidc.RedirectParameters(authorize, client)["error"]);
        var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        Assert.Contains("invalid_grant", await refresh.Content.ReadAsStringAsync(Cancellation));
        Assert.All(await factory.TokenStatusesAsync(directory.Tenant, user.Id), status => Assert.NotEqual("valid", status));
        using var again = factory.CreateBrowser();
        Assert.Contains("Invalid email or password.",
            await (await again.TypePasswordAsync(directory.Tenant, user.Email!)).Content.ReadAsStringAsync(Cancellation));
        await AssertEventsAsync(directory, user.Id, "user.updated", "user.disabled");
    }

    [Fact]
    public async Task The_directory_enables_again_a_user_it_disabled()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();

        Assert.False(await directory.SetActiveAsync(browser.Http, user.Id, false));
        Assert.True((await factory.LinkOfAsync(directory.Tenant, user.Id))!.DisabledByDirectory);
        Assert.True(await directory.SetActiveAsync(browser.Http, user.Id, true));

        await browser.SignInAsync(directory.Tenant, user.Email!, TestData.Password);
        Assert.False((await factory.LinkOfAsync(directory.Tenant, user.Id))!.DisabledByDirectory);
        await AssertEventsAsync(directory, user.Id, "user.updated", "user.disabled", "user.enabled");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task The_directory_never_enables_a_user_whom_an_administrator_disabled(bool replacesWhole)
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        await DisableAsAdministratorAsync(directory.Tenant, user.Id);

        var answer = await Scim.ReadAsync(replacesWhole
            ? await directory.SendAsync(browser.Http, HttpMethod.Put, $"Users/{user.Id}", $$"""{ "userName": "{{user.Email}}", "active": true }""")
            : await directory.PatchAsync(browser.Http, user.Id, """{ "op": "Replace", "path": "active", "value": "True" }"""));

        Assert.False(answer.GetProperty("active").GetBoolean());
        Assert.NotNull((await factory.StoredUserAsync(directory.Tenant, user.Id))!.DisabledAt);
        Assert.DoesNotContain(await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserEnabled);
    }

    [Fact]
    public async Task A_user_whom_both_disabled_is_the_administrators_whoever_came_first()
    {
        var directory = await factory.CreateDirectoryAsync();
        var (first, second) = (await factory.CreateUserAsync(directory.Tenant), await factory.CreateUserAsync(directory.Tenant));
        using var browser = factory.CreateBrowser();

        await directory.SetActiveAsync(browser.Http, first.Id, false);
        await DisableAsAdministratorAsync(directory.Tenant, first.Id);
        await DisableAsAdministratorAsync(directory.Tenant, second.Id);
        await directory.SetActiveAsync(browser.Http, second.Id, false);

        Assert.False(await directory.SetActiveAsync(browser.Http, first.Id, true));
        Assert.False(await directory.SetActiveAsync(browser.Http, second.Id, true));
        // Both are on record for the first user: the directory's, then the administrator's.
        Assert.Equal(2, (await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(first.Id))).Count(e => e.Action == AuditActions.UserDisabled));
        Assert.Single(await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(second.Id)), e => e.Action == AuditActions.UserDisabled);
    }

    [Fact]
    public async Task A_user_whom_an_administrator_enabled_again_is_the_directorys_to_disable_and_enable()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        await directory.SetActiveAsync(browser.Http, user.Id, false);

        await factory.UseAsync<UserAdminService, AdminResult>(directory.Tenant, async users => await users.EnableAsync((await users.FindAsync(user.Id))!));

        Assert.Null((await factory.StoredUserAsync(directory.Tenant, user.Id))!.DisabledAt);
        Assert.False(await directory.SetActiveAsync(browser.Http, user.Id, false));
        Assert.True(await directory.SetActiveAsync(browser.Http, user.Id, true));
    }

    [Fact]
    public async Task An_administrators_disabling_that_lands_while_the_directory_enables_stays()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        await directory.SetActiveAsync(browser.Http, user.Id, false);

        // The directory's request has read the user, whom it disabled, and waits for their row behind the administrator.
        var active = true;
        await factory.QueueOnUserAsync(user.Id,
            () => DisableAsAdministratorAsync(directory.Tenant, user.Id),
            async () => active = await directory.SetActiveAsync(browser.Http, user.Id, true));

        Assert.False(active);
        Assert.NotNull((await factory.StoredUserAsync(directory.Tenant, user.Id))!.DisabledAt);
    }

    [Fact]
    public async Task A_user_created_inactive_is_disabled_by_the_directory_from_the_start()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();

        var created = await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test", active: false);
        var id = Scim.IdOf(created);

        Assert.False(created.GetProperty("active").GetBoolean());
        await AssertEventsAsync(directory, id, "user.created", "user.disabled");
        Assert.True(await directory.SetActiveAsync(browser.Http, id, true));
    }

    [Fact]
    public async Task A_new_address_is_unproven_ends_the_sessions_and_is_told_to_the_old_one()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(directory.Tenant, user.Email!, TestData.Password);
        var email = $"{TestData.Unique("new")}@example.test";

        var changed = await Scim.ReadAsync(await directory.PatchAsync(browser.Http, user.Id,
            $$"""{ "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "{{email}}" }"""));

        Assert.Equal(email, Scim.EmailOf(changed));
        var stored = (await factory.StoredUserAsync(directory.Tenant, user.Id))!;
        Assert.Equal((email, false), (stored.Email, stored.EmailConfirmed));
        Assert.Equal(0, await factory.SessionCountAsync(directory.Tenant, user.Id));
        Assert.Single(factory.Emails.SentTo(user.Email!));
        Assert.Empty(factory.Emails.SentTo(email));
        // What the directory calls them is another matter: their address of before, until it says otherwise.
        Assert.Equal(user.Email, changed.GetProperty("userName").GetString());
    }

    [Fact]
    public async Task Another_userName_leaves_the_address_and_the_sessions_alone()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(directory.Tenant, user.Email!, TestData.Password);
        var userName = $"{TestData.Unique("Upn")}@corp.example.test";

        var changed = await Scim.ReadAsync(await directory.PatchAsync(browser.Http, user.Id,
            $$"""{ "op": "replace", "value": { "userName": "{{userName}}", "externalId": "e-1", "emails": [{ "value": "{{user.Email!.ToUpperInvariant()}}" }] } }"""));

        Assert.Equal((userName, user.Email), (changed.GetProperty("userName").GetString(), Scim.EmailOf(changed)));
        Assert.Equal(1, await factory.SessionCountAsync(directory.Tenant, user.Id));
        Assert.True((await factory.StoredUserAsync(directory.Tenant, user.Id))!.EmailConfirmed);
        Assert.Empty(await directory.FindAsync(browser.Http, $"userName eq \"{user.Email}\""));
        var updated = Assert.Single(await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(user.Id)), e => e.Action == AuditActions.UserUpdated);
        Assert.Equal("user_name external_id directory", AuditService.DataOf(updated)["fields"]);
    }

    [Fact]
    public async Task A_taken_userName_or_address_is_refused_and_changes_nothing()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        var (http, tenant) = (browser.Http, directory.Tenant);
        var managed = await directory.CreateUserAsync(http, $"{TestData.Unique("managed")}@example.test", TestData.Unique("Managed"));
        var there = await factory.CreateUserAsync(tenant);
        var mine = Scim.IdOf(await directory.CreateUserAsync(http, $"{TestData.Unique("mine")}@example.test"));
        var before = await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Get, $"Users/{mine}"));
        var free = $"{TestData.Unique("free")}@example.test";
        // The other's userName in another case, the other's address, and the address of someone no directory manages, as either.
        (string UserName, string Email)[] taken =
        [
            (managed.GetProperty("userName").GetString()!.ToUpperInvariant(), free),
            (free, Scim.EmailOf(managed)!.ToUpperInvariant()),
            (there.Email!, free),
            (free, there.Email!),
        ];

        foreach (var (userName, email) in taken)
        {
            var body = $$"""{ "userName": "{{userName}}", "emails": [{ "value": "{{email}}" }], "name": { "givenName": "Changed" }, "active": false }""";
            foreach (var refused in new[]
            {
                await directory.SendAsync(http, HttpMethod.Post, "Users", body),
                await directory.SendAsync(http, HttpMethod.Put, $"Users/{mine}", body),
                await directory.PatchAsync(http, mine, $$"""{ "op": "replace", "value": {{body}} }"""),
            })
            {
                var detail = await Scim.RefusedAsync(refused, HttpStatusCode.Conflict, "uniqueness");
                Assert.DoesNotContain("example.test", detail);
            }
        }

        Assert.Equal(before.GetRawText(), (await Scim.ReadAsync(await directory.SendAsync(http, HttpMethod.Get, $"Users/{mine}"))).GetRawText());
        await AssertEventsAsync(directory, mine, "user.created");
        Assert.Empty(await directory.FindAsync(http, $"userName eq \"{free}\""));
    }

    [Theory]
    [InlineData("""{ "op": "replace", "path": "active", "value": "maybe" }""", "invalidValue", "active")]
    [InlineData("""{ "op": "replace", "path": "id", "value": "0" }""", "mutability", "id")]
    [InlineData("""{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": "not-an-address" }""", "invalidValue", "emails")]
    // Identity's own rule: an address is a user name too, and these characters aren't allowed in one.
    [InlineData("""{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": "o'neil#1@example.test" }""", "invalidValue", "emails")]
    [InlineData("""{ "op": "replace", "path": "name.familyName", "value": "NUL\u0000" }""", "invalidValue", "name.familyName")]
    [InlineData("""{ "op": "replace", "path": "externalId", "value": "line\nbreak" }""", "invalidValue", "externalId")]
    [InlineData("""{ "op": "replace", "path": "userName", "value": "NUL\u0000" }""", "invalidValue", "userName")]
    public async Task A_patch_with_one_wrong_operation_changes_nothing(string wrong, string scimType, string attribute)
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();

        var refused = await directory.PatchAsync(browser.Http, user.Id,
            """{ "op": "replace", "value": { "name": { "givenName": "Changed" }, "externalId": "changed", "active": false } }""", wrong);

        Assert.StartsWith($"{attribute}:", await Scim.RefusedAsync(refused, HttpStatusCode.BadRequest, scimType));
        var stored = (await factory.StoredUserAsync(directory.Tenant, user.Id))!;
        Assert.Equal(("Ada", null, user.ConcurrencyStamp), (stored.FirstName, stored.DisabledAt, stored.ConcurrencyStamp));
        Assert.Null(await factory.LinkOfAsync(directory.Tenant, user.Id));
        Assert.Empty(await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(user.Id)));
    }

    [Fact]
    public async Task Values_that_are_too_long_are_refused()
    {
        var directory = await factory.CreateDirectoryAsync();
        using var browser = factory.CreateBrowser();
        foreach (var (member, length) in new[] { ("userName", 257), ("externalId", 257), ("name.givenName", 101), ("name.familyName", 101) })
        {
            // Members are paths too, and the last word counts.
            var body = $$"""{ "userName": "{{TestData.Unique("user")}}@example.test", "emails": [{ "value": "{{TestData.Unique("user")}}@example.test" }], "{{member}}": "{{new string('x', length)}}" }""";
            Assert.StartsWith($"{member}:", await Scim.RefusedAsync(await directory.SendAsync(browser.Http, HttpMethod.Post, "Users", body), HttpStatusCode.BadRequest, "invalidValue"));
            Assert.Empty(await directory.FindAsync(browser.Http, $"userName eq \"{new string('x', length)}\""));
        }

        // The longest that fits, of characters that Unicode's composed form makes three times longer.
        var longest = string.Concat(Enumerable.Repeat("\U0001D160", 128));
        var id = Scim.IdOf(await directory.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test", longest));
        Assert.Equal(id, Scim.IdOf(Assert.Single(await directory.FindAsync(browser.Http, $"userName eq \"{longest}\""))));
    }

    [Fact]
    public async Task Deleting_a_user_erases_them_and_frees_their_names()
    {
        var directory = await factory.CreateDirectoryAsync();
        var user = await factory.CreateUserAsync(directory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(directory.Tenant, user.Email!, TestData.Password);
        await directory.PatchAsync(browser.Http, user.Id, """{ "op": "add", "path": "externalId", "value": "e-1" }""");

        Assert.Equal(HttpStatusCode.NoContent, (await directory.SendAsync(browser.Http, HttpMethod.Delete, $"Users/{user.Id}")).StatusCode);

        var wiped = await factory.UseAsync<AuthServerDbContext, User>(directory.Tenant, db =>
            db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter]).AsNoTracking().SingleAsync(row => row.Id == user.Id, Cancellation));
        Assert.Equal((null, "", true), (wiped.Email, wiped.FirstName, wiped.DeletedAt is not null));
        Assert.Null(await factory.LinkOfAsync(directory.Tenant, user.Id));
        Assert.Equal(0, await factory.SessionCountAsync(directory.Tenant, user.Id));
        await AssertEventsAsync(directory, user.Id, "user.updated", "user.deleted");
        var again = await directory.CreateUserAsync(browser.Http, user.Email!);
        Assert.NotEqual(user.Id, Scim.IdOf(again));
    }

    [Fact]
    public async Task An_administrator_is_read_and_never_changed()
    {
        var directory = await factory.CreateDirectoryAsync();
        var administrator = await factory.CreateUserAsync(directory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(directory.Tenant, administrator.Email!, TestData.Password);
        var path = $"Users/{administrator.Id}";

        var read = await Scim.ReadAsync(await directory.SendAsync(browser.Http, HttpMethod.Get, path));
        foreach (var refused in new[]
        {
            await directory.PatchAsync(browser.Http, administrator.Id, """{ "op": "Replace", "path": "active", "value": "False" }"""),
            await directory.PatchAsync(browser.Http, administrator.Id, """{ "op": "add", "path": "nickName", "value": "Babs" }"""),
            await directory.SendAsync(browser.Http, HttpMethod.Put, path, $$"""{ "userName": "{{administrator.Email}}", "active": false }"""),
            await directory.SendAsync(browser.Http, HttpMethod.Delete, path),
        })
            await Scim.RefusedAsync(refused, HttpStatusCode.Forbidden);

        Assert.DoesNotContain("administrator", read.GetRawText(), StringComparison.OrdinalIgnoreCase);
        var stored = (await factory.StoredUserAsync(directory.Tenant, administrator.Id))!;
        Assert.Equal((null, administrator.Email), (stored.DisabledAt, stored.Email));
        Assert.Equal(1, await factory.SessionCountAsync(directory.Tenant, administrator.Id));
        Assert.Null(await factory.LinkOfAsync(directory.Tenant, administrator.Id));
    }

    [Fact]
    public async Task A_user_belongs_to_the_first_directory_that_creates_or_changes_them()
    {
        var one = await factory.CreateDirectoryAsync();
        var two = await factory.CreateDirectoryAsync(one.Tenant);
        using var browser = factory.CreateBrowser();
        var created = Scim.IdOf(await one.CreateUserAsync(browser.Http, $"{TestData.Unique("user")}@example.test", externalId: "e-1"));
        var there = await factory.CreateUserAsync(one.Tenant);
        // One that changes nothing about them makes them its own too.
        await Scim.ReadAsync(await one.PatchAsync(browser.Http, there.Id, """{ "op": "add", "path": "nickName", "value": "Babs" }"""));

        foreach (var id in new[] { created, there.Id })
        {
            await Scim.RefusedAsync(await two.PatchAsync(browser.Http, id, """{ "op": "replace", "path": "active", "value": false }"""), HttpStatusCode.Forbidden);
            await Scim.RefusedAsync(await two.SendAsync(browser.Http, HttpMethod.Delete, $"Users/{id}"), HttpStatusCode.Forbidden);
            var read = await Scim.ReadAsync(await two.SendAsync(browser.Http, HttpMethod.Get, $"Users/{id}"));
            Assert.True(read.GetProperty("active").GetBoolean());
            // What another directory calls them isn't its business.
            Assert.False(read.TryGetProperty("externalId", out _));
        }

        Assert.Empty(await two.FindAsync(browser.Http, "externalId eq \"e-1\""));
        Assert.Equal(created, Scim.IdOf(Assert.Single(await one.FindAsync(browser.Http, "externalId eq \"e-1\""))));
        var adopted = Assert.Single(await factory.AuditEventsAboutAsync(one.Tenant, AuditSubject.User(there.Id)));
        Assert.Equal((AuditActions.UserUpdated, "directory"), (adopted.Action, AuditService.DataOf(adopted)["fields"]));
    }

    [Fact]
    public async Task Of_two_directories_that_change_a_user_at_once_one_gets_them()
    {
        var one = await factory.CreateDirectoryAsync();
        var two = await factory.CreateDirectoryAsync(one.Tenant);
        var user = await factory.CreateUserAsync(one.Tenant);
        using var browser = factory.CreateBrowser();
        using var other = factory.CreateBrowser();
        const string rename = """{ "op": "replace", "path": "name.givenName", "value": "Grace" }""";

        // Both have read a user without a directory, and wait for their row.
        HttpResponseMessage? first = null, second = null;
        await factory.QueueOnUserAsync(user.Id,
            async () => first = await one.PatchAsync(browser.Http, user.Id, rename),
            async () => second = await two.PatchAsync(other.Http, user.Id, """{ "op": "replace", "path": "active", "value": false }"""));

        await Scim.ReadAsync(first!);
        await Scim.RefusedAsync(second!, HttpStatusCode.Forbidden);
        Assert.Null((await factory.StoredUserAsync(one.Tenant, user.Id))!.DisabledAt);
    }

    [Fact]
    public async Task A_directory_never_erases_a_user_whom_another_one_just_took_over()
    {
        var one = await factory.CreateDirectoryAsync();
        var two = await factory.CreateDirectoryAsync(one.Tenant);
        var user = await factory.CreateUserAsync(one.Tenant);
        using var browser = factory.CreateBrowser();
        using var other = factory.CreateBrowser();

        // Both have read a user without a directory, and wait for their row.
        HttpResponseMessage? first = null, second = null;
        await factory.QueueOnUserAsync(user.Id,
            async () => first = await one.PatchAsync(browser.Http, user.Id, """{ "op": "replace", "path": "name.givenName", "value": "Grace" }"""),
            async () => second = await two.SendAsync(other.Http, HttpMethod.Delete, $"Users/{user.Id}"));

        await Scim.ReadAsync(first!);
        await Scim.RefusedAsync(second!, HttpStatusCode.Forbidden);
        Assert.Equal("Grace", (await factory.StoredUserAsync(one.Tenant, user.Id))!.FirstName);
    }

    [Fact]
    public async Task Of_two_creations_of_a_user_at_once_one_succeeds_whole()
    {
        var directory = await factory.CreateDirectoryAsync();
        var userName = TestData.Unique("ada");
        var emails = Enumerable.Range(0, 6).Select(_ => $"{TestData.Unique("user")}@example.test").ToList();
        var browsers = emails.ConvertAll(_ => factory.CreateBrowser());

        // The same userName with different addresses: only the link's unique name can refuse them, with the user's own save.
        var answers = await Task.WhenAll(emails.Select((email, index) => directory.SendAsync(browsers[index].Http, HttpMethod.Post, "Users",
            $$"""{ "userName": "{{userName}}", "emails": [{ "value": "{{email}}" }] }""")));

        Assert.Single(answers, answer => answer.StatusCode == HttpStatusCode.Created);
        foreach (var refused in answers.Where(answer => answer.StatusCode != HttpStatusCode.Created))
            await Scim.RefusedAsync(refused, HttpStatusCode.Conflict, "uniqueness");
        // No user without their link is left behind.
        Assert.Equal(1, await factory.UseAsync<AuthServerDbContext, int>(directory.Tenant, db => db.Users.CountAsync(Cancellation)));
        browsers.ForEach(browser => browser.Dispose());
    }

    [Fact]
    public async Task A_deleted_clients_users_stay_and_the_next_directory_takes_them_over()
    {
        var one = await factory.CreateDirectoryAsync();
        var two = await factory.CreateDirectoryAsync(one.Tenant);
        using var browser = factory.CreateBrowser();
        var (email, userName) = ($"{TestData.Unique("user")}@example.test", TestData.Unique("ada"));
        var id = Scim.IdOf(await one.CreateUserAsync(browser.Http, email, userName, "of-one"));
        await one.SetActiveAsync(browser.Http, id, false);

        await factory.UseAsync<ClientService, AdminResult>(one.Tenant, async clients =>
            await clients.DeleteAsync((await clients.ListAsync(Cancellation)).Single(client => client.ClientId == one.Client.ClientId).Id, forAdminApi: false, Cancellation));

        Assert.Null((await factory.LinkOfAsync(one.Tenant, id))!.ClientId);
        var found = Assert.Single(await two.FindAsync(browser.Http, $"userName eq \"{userName}\""));
        Assert.Equal((id, false), (Scim.IdOf(found), found.TryGetProperty("externalId", out _)));
        // The directory disabled them, whichever client it was then.
        Assert.True(await two.SetActiveAsync(browser.Http, id, true));
        var link = (await factory.LinkOfAsync(one.Tenant, id))!;
        Assert.Equal((userName, null), (link.UserName, link.ExternalId));
        Assert.NotNull(link.ClientId);
    }

    [Fact]
    public async Task No_event_or_log_holds_what_a_directory_sent_or_looked_for()
    {
        var directory = await factory.CreateDirectoryAsync();
        // The same server with every log that AuthServer and OpenIddict can write.
        await using var traced = factory.WithTraceLogging("AuthServer");
        await using var tracedProtocol = factory.WithTraceLogging();
        foreach (var server in new[] { traced, tracedProtocol })
        {
            using var browser = AuthServerFactory.CreateBrowser(server);
            var own = directory with { Token = await Oidc.ClientCredentialsAsync(browser.Http, directory.Client, scope: null) };
            var (secret, more) = ($"secretuser{Guid.NewGuid():N}", $"secretmore{Guid.NewGuid():N}");

            var id = Scim.IdOf(await own.CreateUserAsync(browser.Http, $"{secret}@example.test", $"{secret}-name", $"{secret}-ext"));
            await own.FindAsync(browser.Http, $"userName eq \"{secret}-name\"");
            await own.FindAsync(browser.Http, $"emails.value eq \"{more}@example.test\" and externalId eq \"{more}\"");
            await own.SendAsync(browser.Http, HttpMethod.Get, $"Users?filter=displayName%20eq%20%22{more}%22");
            await Scim.ReadAsync(await own.PatchAsync(browser.Http, id, $$"""{ "op": "replace", "value": { "userName": "{{more}}", "name.givenName": "{{more}}" } }"""));
            await own.PatchAsync(browser.Http, id, $$"""{ "op": "replace", "path": "active", "value": "{{more}}" }""", $$"""{ "op": "{{more}}" }""");
            await own.SendAsync(browser.Http, HttpMethod.Post, "Users", $$"""{ "userName": "{{more}}", "emails": [{ "value": "{{secret}}@example.test" }] }""");
            await own.SendAsync(browser.Http, HttpMethod.Delete, $"Users/{id}");

            Assert.False(factory.Logs.Contains(secret));
            Assert.False(factory.Logs.Contains(more));
            // The ids are there: who did what to whom.
            Assert.True(factory.Logs.Contains(id.ToString()));
            var events = await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(id));
            Assert.All(events, e => Assert.DoesNotContain("secret", $"{e.Data} {e.Reason} {e.ActorId} {e.SubjectId}"));
        }
    }

    private Task DisableAsAdministratorAsync(TestTenant tenant, Guid userId) =>
        factory.UseAsync<UserAdminService, bool>(tenant, async users =>
        {
            await users.DisableAsync((await users.FindAsync(userId))!, Cancellation);
            return true;
        });

    // The directory's own changes, apart from what ending sessions records; every one with its client as the actor.
    private async Task AssertEventsAsync(TestDirectory directory, Guid userId, params string[] actions)
    {
        var events = (await factory.AuditEventsAboutAsync(directory.Tenant, AuditSubject.User(userId)))
            .Where(e => e.ActorType == AuditActorTypes.Client && e.Action != AuditActions.UserSessionsEnded).ToList();
        Assert.Equal(actions.Order(), events.Select(e => e.Action).Order());
        Assert.All(events, e => Assert.Equal(directory.Client.ClientId, e.ActorId));
    }
}
