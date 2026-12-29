using AuthServer.Core;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Seeding;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// A seed file (ADR-0009) creates, at startup, the tenants, API scopes, clients and users it lists that don't exist yet, and leaves the
/// others as they are. Each test starts a second server on the shared database with its own file, then checks the result through the
/// shared server, as a consumer would.
/// </summary>
public sealed class SeedingTests(AuthServerFactory factory) : IDisposable
{
    private const string Password = "seeds grow in the dark";

    private readonly List<string> _files = [];
    private readonly List<string> _variables = [];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_seed_file_creates_its_tenant_with_its_api_scopes_clients_and_users()
    {
        var slug = NewSlug();
        var (serviceSecretVariable, serviceSecret) = Variable(Guid.NewGuid().ToString("N"));
        var (webSecretVariable, webSecret) = Variable(Guid.NewGuid().ToString("N"));
        var (passwordVariable, password) = Variable(Password);
        var userId = Guid.CreateVersion7();
        var ada = $"{TestData.Unique("ada")}@example.test";
        var bob = $"{TestData.Unique("bob")}@example.test";

        Start($$"""
            {
              "tenants": [{
                "slug": "{{slug}}", "displayName": "Seeded", "signUp": "closed",
                "scopes": [{ "name": "orders-api", "displayName": "Orders" }],
                "clients": [
                  { "clientId": "orders-service", "displayName": "Orders back end", "type": "service", "secret": "${{{serviceSecretVariable}}}",
                    "scopes": ["admin.users.read", "orders-api"] },
                  { "clientId": "web", "displayName": "Web", "type": "confidential", "secret": "${{{webSecretVariable}}}",
                    "redirectUris": ["https://web.test/callback"], "postLogoutRedirectUris": ["https://web.test/signed-out"] }
                ],
                "users": [
                  { "id": "{{userId}}", "email": "{{ada}}", "firstName": "Ada", "password": "${{{passwordVariable}}}", "emailVerified": true },
                  { "email": "{{bob}}", "lastName": "Invited" }
                ]
              }]
            }
            """);

        var tenant = await factory.FindTenantAsync(slug);
        using var browser = factory.CreateBrowser();

        // The service client holds the secret its owner gave the file, and the admin scope the file gave it.
        var service = new TestClient(tenant, "orders-service", string.Empty, string.Empty, serviceSecret);
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, "admin.users.read orders-api");
        var seeded = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Get, $"users/{userId}"));
        Assert.Equal((ada, true, "active"),
            (seeded.GetProperty("email").GetString(), seeded.GetProperty("emailVerified").GetBoolean(), seeded.GetProperty("status").GetString()));
        var invited = await AdminApi.ReadJsonAsync(
            await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, "users/lookup", new { email = bob }));
        Assert.Equal("invited", Assert.Single(invited.GetProperty("items").EnumerateArray()).GetProperty("status").GetString());

        // The user signs in to the confidential client with the file's password, and their subject is the id the file gave.
        var web = new TestClient(tenant, "web", "https://web.test/callback", "https://web.test/signed-out", webSecret);
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, web, "openid", pkce, ada, password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, web, code, pkce);
        Assert.Equal(userId.ToString(), (await Oidc.ValidateAsync(browser.Http, tenant, tokens.IdentityToken!, "web")).Subject);
    }

    [Fact]
    public async Task Seeding_records_what_it_creates_with_the_system_as_actor()
    {
        var slug = NewSlug();
        var (variable, _) = Variable(Guid.NewGuid().ToString("N"));
        var email = $"{TestData.Unique("user")}@example.test";

        Start($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Seeded",
              "scopes": [{ "name": "orders-api" }],
              "clients": [{ "clientId": "svc", "displayName": "Service", "type": "service", "secret": "${{{variable}}}" }],
              "users": [{ "email": "{{email}}" }] }] }
            """);

        var tenant = await factory.FindTenantAsync(slug);
        var created = Assert.Single(await factory.AuditEventsAboutAsync(factory.System, AuditSubject.Tenant(tenant.Id)));
        Assert.Equal((AuditActions.TenantCreated, AuditActorTypes.System), (created.Action, created.ActorType));

        var inTenant = await factory.AuditEventsAsync(tenant, e => true);
        Assert.Equal(
            [AuditActions.ApiScopeCreated, AuditActions.ClientCreated, AuditActions.UserCreated],
            inTenant.Select(e => e.Action).Order(StringComparer.Ordinal));
        Assert.All(inTenant, e => Assert.Equal((AuditActorTypes.System, null, null), (e.ActorType, e.ActorId, e.IpAddress)));
    }

    [Fact]
    public async Task Starting_again_creates_what_was_added_and_leaves_what_exists_as_it_is()
    {
        var slug = NewSlug();
        var (firstVariable, firstSecret) = Variable(Guid.NewGuid().ToString("N"));
        var (secondVariable, secondSecret) = Variable(Guid.NewGuid().ToString("N"));
        var email = $"{TestData.Unique("added")}@example.test";

        Start($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "First",
              "clients": [{ "clientId": "svc", "displayName": "First", "type": "service", "secret": "${{{firstVariable}}}", "scopes": ["admin.users.read"] }] }] }
            """);
        // The same file, edited: other settings and secret for what exists, and a user added.
        Start($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Second", "signUp": "open",
              "clients": [{ "clientId": "svc", "displayName": "Second", "type": "service", "secret": "${{{secondVariable}}}", "scopes": ["admin.users.manage"] }],
              "users": [{ "email": "{{email}}" }] }] }
            """);

        var tenant = await factory.FindTenantAsync(slug);
        using var browser = factory.CreateBrowser();
        var client = new TestClient(tenant, "svc", string.Empty, string.Empty, firstSecret);

        // The client keeps its first secret and scopes; the file's new ones changed nothing.
        var token = await Oidc.ClientCredentialsAsync(browser.Http, client, "admin.users.read");
        Assert.Equal("invalid_client", await ErrorAsync(
            await Oidc.PostTokenRequestAsync(browser.Http, client with { Secret = secondSecret }, ("grant_type", "client_credentials"))));
        Assert.Equal("invalid_request", await ErrorAsync(
            await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "client_credentials"), ("scope", "admin.users.manage"))));
        Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.Client("svc")));
        Assert.Equal(("First", SignUpMode.Closed), await StoredTenantAsync(slug) is { } stored ? (stored.DisplayName, stored.SignUp) : default);

        // The user added to the file was created.
        var added = await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, tenant, token, HttpMethod.Post, "users/lookup", new { email }));
        Assert.Single(added.GetProperty("items").EnumerateArray());
    }

    [Fact]
    public async Task A_seeded_api_client_is_left_as_it_is_once_its_api_scope_names_another_api()
    {
        var slug = NewSlug();
        var (variable, _) = Variable(Guid.NewGuid().ToString("N"));
        var json = $$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Changed",
              "scopes": [{ "name": "orders-api" }],
              "clients": [{ "clientId": "orders-api", "displayName": "Orders API", "type": "api", "secret": "${{{variable}}}" }] }] }
            """;
        Start(json);
        var tenant = await factory.FindTenantAsync(slug);

        // The tenant's administrator gives the scope another API, which the API client's id no longer names.
        var updated = await factory.UseAsync<ScopeService, AdminResult>(tenant, async scopes =>
            await scopes.UpdateAsync(Assert.Single(await scopes.ListDetailsAsync(Cancellation)).Id, new ScopeUpdate(null, null, ["orders"]), Cancellation));
        Assert.True(updated.Succeeded, string.Join(" ", updated.Errors));

        Start(json);

        Assert.True(factory.Logs.Contains($"Seeding: client orders-api in tenant {slug} exists: left as it is"));
    }

    [Fact]
    public async Task A_seeded_client_is_left_as_it_is_once_a_scope_it_named_is_deleted()
    {
        var tenant = await factory.CreateTenantAsync();
        var scope = await factory.CreateApiScopeAsync(tenant);
        var (variable, _) = Variable(Guid.NewGuid().ToString("N"));
        var json = $$"""
            { "tenants": [{ "slug": "{{tenant.Slug}}", "displayName": "Test tenant",
              "clients": [{ "clientId": "svc", "displayName": "Service", "type": "service", "secret": "${{{variable}}}", "scopes": ["{{scope}}"] }] }] }
            """;
        Start(json);

        // The tenant's administrator takes the scope from the client, then deletes it.
        var changed = await factory.UseAsync<ClientService, AdminResult<string?>>(tenant, async clients =>
            await clients.UpdateAsync(Assert.Single(await clients.ListDetailsAsync(Cancellation)).Id, new ClientUpdate("Service", [], [], []), Cancellation));
        Assert.True(changed.Succeeded, string.Join(" ", changed.Errors));
        var deleted = await factory.UseAsync<ScopeService, AdminResult>(tenant, async scopes =>
            await scopes.DeleteAsync(Assert.Single(await scopes.ListDetailsAsync(Cancellation)).Id, Cancellation));
        Assert.True(deleted.Succeeded, string.Join(" ", deleted.Errors));

        Start(json);

        Assert.True(factory.Logs.Contains($"Seeding: client svc in tenant {tenant.Slug} exists: left as it is"));
    }

    [Fact]
    public async Task A_seeded_user_whose_email_address_changed_is_found_by_their_id_and_left_as_they_are()
    {
        var slug = NewSlug();
        var id = Guid.CreateVersion7();
        var json = $$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Moved", "users": [{ "id": "{{id}}", "email": "{{TestData.Unique("before")}}@example.test" }] }] }
            """;
        Start(json);
        var tenant = await factory.FindTenantAsync(slug);
        var changed = await factory.UseAsync<UserAdminService, AdminResult<User>>(tenant, async users =>
            await users.UpdateAsync((await users.FindAsync(id))!, new UserChanges(Email: $"{TestData.Unique("after")}@example.test"), Cancellation));
        Assert.True(changed.Succeeded, string.Join(" ", changed.Errors));

        Start(json);

        Assert.True(factory.Logs.Contains($"Seeding: user {id} in tenant {slug} exists: left as it is"));
        Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserCreated));
    }

    [Fact]
    public async Task A_seeded_user_erased_since_stays_erased_and_the_next_start_goes_on()
    {
        var slug = NewSlug();
        var id = Guid.CreateVersion7();
        var json = $$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Erased", "users": [{ "id": "{{id}}", "email": "{{TestData.Unique("erased")}}@example.test" }] }] }
            """;
        Start(json);
        var tenant = await factory.FindTenantAsync(slug);
        // The tenant's back end erases them, and the file still lists them.
        Assert.True(await factory.UseAsync<UserAdminService, bool>(tenant, async users => await users.EraseAsync((await users.FindAsync(id))!, Cancellation)));

        Start(json);

        Assert.True(factory.Logs.Contains($"Seeding: user {id} in tenant {slug} was erased: left erased"));
        Assert.True(await factory.UseAsync<IUserErasureStore, bool>(tenant, erasure => erasure.IsErasedAsync(id, Cancellation)));
        Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserCreated));
    }

    [Fact]
    public async Task An_id_held_by_an_erased_user_of_another_tenant_still_stops_startup()
    {
        var other = await factory.CreateUserAsync(factory.Tenant);
        Assert.True(await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users => await users.EraseAsync((await users.FindAsync(other.Id))!, Cancellation)));
        var slug = NewSlug();

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Never", "users": [{ "id": "{{other.Id}}", "email": "{{TestData.Unique("seeded")}}@example.test" }] }] }
            """);

        Assert.Contains($"tenant '{slug}', user 1 (id {other.Id}): user.id_taken: This id belongs to a user of another tenant", error.Message);
    }

    [Fact]
    public async Task Seeding_never_promotes_or_changes_an_account_that_exists()
    {
        // Someone registered the address before the file listed it: they mustn't become an administrator, nor get the file's password.
        var tenant = await factory.CreateTenantAsync();
        var existing = await factory.CreateUserAsync(tenant, emailConfirmed: false);
        var (variable, password) = Variable($"{Password}-{Guid.NewGuid():N}");

        Start($$"""
            { "tenants": [{ "slug": "{{tenant.Slug}}", "displayName": "Test tenant",
              "users": [{ "email": "{{existing.Email!.ToUpperInvariant()}}", "firstName": "Seeded", "password": "${{{variable}}}",
                          "emailVerified": true, "administrator": true }] }] }
            """);

        var (stored, filePasswordWorks) = await factory.UseAsync<UserManager<User>, (User?, bool)>(tenant, async users =>
            await users.FindByIdAsync(existing.Id.ToString()) is { } user ? (user, await users.CheckPasswordAsync(user, password)) : (null, false));
        Assert.NotNull(stored);
        Assert.Equal((false, false, "Ada", existing.Email), (stored.IsAdministrator, stored.EmailConfirmed, stored.FirstName, stored.Email));
        Assert.False(filePasswordWorks);
        Assert.Empty(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserCreated));
    }

    [Fact]
    public async Task A_password_without_a_verified_address_stops_startup_before_anything_is_written()
    {
        // ADR-0020: the seed password would survive the owner's confirmation through the sign-in page's link.
        var slug = NewSlug();
        var (secretVariable, _) = Variable(Guid.NewGuid().ToString("N"));
        var (variable, password) = Variable($"{Password}-{Guid.NewGuid():N}");
        var email = $"{TestData.Unique("unverified")}@example.test";

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Never",
              "clients": [{ "clientId": "svc", "displayName": "Service", "type": "service", "secret": "${{{secretVariable}}}" }],
              "users": [{ "email": "{{email}}", "password": "${{{variable}}}" }] }] }
            """);

        Assert.Contains($"tenant '{slug}', user 1: a user with a password needs \"emailVerified\": true", error.Message);
        Assert.DoesNotContain(password, error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain(email, error.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Null(await StoredTenantAsync(slug));
    }

    [Fact]
    public async Task An_entry_that_gives_an_existing_unverified_user_a_password_stops_startup_and_leaves_them_as_they_are()
    {
        // The rule depends on the file alone: it holds for a user who exists, whom seeding never changes (ADR-0010).
        var tenant = await factory.CreateTenantAsync();
        var existing = await factory.CreateUserAsync(tenant, emailConfirmed: false);
        var (variable, password) = Variable($"{Password}-{Guid.NewGuid():N}");

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{tenant.Slug}}", "displayName": "Test tenant",
              "users": [{ "email": "{{existing.Email}}", "password": "${{{variable}}}", "emailVerified": false }] }] }
            """);

        Assert.Contains($"tenant '{tenant.Slug}', user 1: a user with a password needs \"emailVerified\": true", error.Message);
        var (stored, filePasswordWorks) = await factory.UseAsync<UserManager<User>, (User?, bool)>(tenant, async users =>
            await users.FindByIdAsync(existing.Id.ToString()) is { } user ? (user, await users.CheckPasswordAsync(user, password)) : (null, false));
        Assert.NotNull(stored);
        Assert.False(stored.EmailConfirmed);
        Assert.False(filePasswordWorks);
    }

    [Fact]
    public async Task A_file_that_breaks_a_rule_stops_startup_before_anything_is_written()
    {
        var slug = NewSlug();
        var (variable, _) = Variable(Guid.NewGuid().ToString("N"));

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Never",
              "scopes": [{ "name": "orders-api" }],
              "clients": [{ "clientId": "svc", "displayName": "Service", "type": "service", "secret": "${{{variable}}}", "scopes": ["missing-api"] }] }] }
            """);

        Assert.Contains($"tenant '{slug}', client 'svc': the scope 'missing-api' is neither one of the file's API scopes", error.Message);
        Assert.Null(await StoredTenantAsync(slug));
    }

    [Fact]
    public async Task A_password_that_breaks_the_rules_stops_startup_before_anything_is_written()
    {
        var slug = NewSlug();
        var (variable, password) = Variable("short");

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Never", "users": [{ "email": "{{TestData.Unique("weak")}}@example.test", "password": "${{{variable}}}", "emailVerified": true }] }] }
            """);

        Assert.Contains($"tenant '{slug}', user 1: its password doesn't meet the server's rules: PasswordTooShort", error.Message);
        Assert.DoesNotContain(password, error.Message, StringComparison.Ordinal);
        Assert.Null(await StoredTenantAsync(slug));
    }

    [Theory]
    [InlineData("Password1234567!", PasswordRules.TooCommon)]
    [InlineData("                    ", PasswordRules.OnlySpaces)]
    [InlineData("Wideline Belizaire", PasswordRules.OwnWords)]
    // The name of the tenant that the same file creates: it doesn't exist yet when the file is checked.
    [InlineData("Harbour-Lights 2026", PasswordRules.OwnWords)]
    public async Task A_guessable_password_stops_startup_before_anything_is_written(string typed, string code)
    {
        var slug = NewSlug();
        var (variable, password) = Variable(typed);

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Harbour Lights", "users": [{ "email": "{{TestData.Unique("weak")}}@example.test",
              "firstName": "Wideline", "lastName": "Belizaire", "password": "${{{variable}}}", "emailVerified": true }] }] }
            """);

        Assert.Contains($"tenant '{slug}', user 1: its password doesn't meet the server's rules: {code}.", error.Message);
        Assert.DoesNotContain(password, error.Message, StringComparison.Ordinal);
        Assert.Null(await StoredTenantAsync(slug));
    }

    [Fact]
    public async Task A_tenant_that_asks_for_longer_passwords_since_never_stops_the_next_start()
    {
        var slug = NewSlug();
        var id = Guid.CreateVersion7();
        var (variable, _) = Variable(Password);
        string File(string users) => $$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Longer", "users": [{{users}}] }] }
            """;
        string Entry(string email, string more = "") => $$"""{ {{more}} "email": "{{email}}@example.test", "password": "${{{variable}}}", "emailVerified": true }""";
        var byEmail = Entry(TestData.Unique("kept"));
        var byId = Entry(TestData.Unique("moved"), $"\"id\": \"{id}\",");
        Start(File($"{byEmail}, {byId}"));
        var tenant = await factory.FindTenantAsync(slug);

        // An administrator of the tenant asks for more than the file's passwords have, and one user's address changes.
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(PasswordMinLength: 40));
        var changed = await factory.UseAsync<UserAdminService, AdminResult<User>>(tenant, async users =>
            await users.UpdateAsync((await users.FindAsync(id))!, new UserChanges(Email: $"{TestData.Unique("after")}@example.test"), Cancellation));
        Assert.True(changed.Succeeded, string.Join(" ", changed.Errors));
        Start(File($"{byEmail}, {byId}"));

        // Erased, the entry's user still holds its id. A user the file adds is under the tenant's length.
        Assert.True(await factory.UseAsync<UserAdminService, bool>(tenant, async users => await users.EraseAsync((await users.FindAsync(id))!, Cancellation)));
        Start(File($"{byEmail}, {byId}"));
        var error = StartFails(File($"{byEmail}, {byId}, {Entry(TestData.Unique("added"))}"));

        Assert.Contains($"tenant '{slug}', user 3: its password doesn't meet the server's rules: PasswordTooShort", error.Message);
        Assert.DoesNotContain("user 1", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("user 2", error.Message, StringComparison.Ordinal);
        Assert.Equal(2, (await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserCreated)).Count);
    }

    [Fact]
    public async Task An_existing_user_s_old_password_in_the_file_never_stops_a_start()
    {
        // Seeded by a version whose rules took it: 8 characters, with a capital and a digit.
        var tenant = await factory.CreateTenantAsync();
        var existing = await factory.CreateUserAsync(tenant);
        var (variable, _) = Variable("Old-Passw0rd");

        Start($$"""
            { "tenants": [{ "slug": "{{tenant.Slug}}", "displayName": "Test tenant",
              "users": [{ "email": "{{existing.Email}}", "password": "${{{variable}}}", "emailVerified": true }] }] }
            """);

        Assert.True(factory.Logs.Contains($"Seeding: user {existing.Id} in tenant {tenant.Slug} exists: left as it is"));
    }

    [Fact]
    public async Task A_taken_user_id_stops_startup_and_a_start_after_the_fix_creates_the_rest()
    {
        var other = await factory.CreateUserAsync(factory.Tenant);
        var slug = NewSlug();
        var email = $"{TestData.Unique("seeded")}@example.test";

        // Ids are unique on the whole server: another tenant's user holds this one.
        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Partly", "scopes": [{ "name": "orders-api" }],
              "users": [{ "id": "{{other.Id}}", "email": "{{email}}" }] }] }
            """);

        Assert.Contains($"tenant '{slug}', user 1 (id {other.Id}): user.id_taken", error.Message);
        Assert.DoesNotContain(email, error.Message, StringComparison.OrdinalIgnoreCase);
        var tenant = await factory.FindTenantAsync(slug);
        Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.ApiScope("orders-api")));
        Assert.Empty(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserCreated));

        Start($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Partly", "scopes": [{ "name": "orders-api" }],
              "users": [{ "email": "{{email}}" }] }] }
            """);

        Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.UserCreated));
        Assert.Single(await factory.AuditEventsAboutAsync(tenant, AuditSubject.ApiScope("orders-api")));
    }

    [Fact]
    public async Task Outside_development_and_testing_a_secret_written_in_the_file_stops_startup()
    {
        var slug = NewSlug();
        var secret = Guid.NewGuid().ToString("N");

        var error = StartFails($$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Never",
              "clients": [{ "clientId": "svc", "displayName": "Service", "type": "service", "secret": "{{secret}}" }] }] }
            """, environment: "Production");

        Assert.Contains($"tenant '{slug}', client 'svc': its secret is written in the file", error.Message);
        Assert.DoesNotContain(secret, error.Message, StringComparison.Ordinal);
        Assert.Null(await StoredTenantAsync(slug));
    }

    [Fact]
    public void A_seed_file_that_does_not_exist_stops_startup()
    {
        var path = Path.Combine(Path.GetTempPath(), $"authserver-missing-{Guid.NewGuid():N}.json");
        using var server = factory.WithWebHostBuilder(builder => builder.UseSetting("AuthServer:Seed:Path", path));

        var error = Assert.IsType<SeedFileException>(Unwrap(Assert.ThrowsAny<Exception>(() => server.Services)));

        Assert.Contains("AuthServer:Seed:Path names a file that doesn't exist", error.Message);
    }

    [Fact]
    public void Seeding_logs_keys_and_ids_never_email_addresses_secrets_or_passwords()
    {
        var slug = NewSlug();
        var (secretVariable, secret) = Variable(Guid.NewGuid().ToString("N"));
        var (passwordVariable, password) = Variable($"{Password}-{Guid.NewGuid():N}");
        var email = $"{TestData.Unique("logged")}@example.test";
        var json = $$"""
            { "tenants": [{ "slug": "{{slug}}", "displayName": "Logged",
              "clients": [{ "clientId": "logged-svc", "displayName": "Service", "type": "service", "secret": "${{{secretVariable}}}" }],
              "users": [{ "email": "{{email}}", "password": "${{{passwordVariable}}}", "emailVerified": true }] }] }
            """;

        Start(json);
        Start(json);

        Assert.True(factory.Logs.Contains($"Seeding: created client logged-svc in tenant {slug}"));
        Assert.True(factory.Logs.Contains($"Seeding: client logged-svc in tenant {slug} exists: left as it is"));
        Assert.False(factory.Logs.Contains(email));
        Assert.False(factory.Logs.Contains(secret));
        Assert.False(factory.Logs.Contains(password));
    }

    /// <summary>ADR-0037: a new tenant's theme must be one the server has. An existing tenant's, in the file or stored, stops nothing.</summary>
    [Fact]
    public async Task A_seeded_tenant_gets_its_theme_and_an_unknown_one_stops_startup_only_for_a_tenant_to_create()
    {
        var slug = NewSlug();
        var refused = NewSlug();
        string File(string tenant, string theme) => $$"""{ "tenants": [{ "slug": "{{tenant}}", "displayName": "Seeded", "theme": "{{theme}}" }] }""";

        Start(File(slug, "harbor"), themes: TestThemes.Settings);
        var tenant = await factory.FindTenantAsync(slug);
        var error = Assert.IsType<SeedFileException>(StartFails(File(refused, "ocean"), themes: TestThemes.Settings));
        Start(File(slug, "ocean"), themes: TestThemes.Settings);
        Start(File(slug, "harbor"));

        Assert.Contains($"tenant '{refused}': the server has no theme named 'ocean'", Assert.Single(error.Problems));
        Assert.Null(await StoredTenantAsync(refused));
        Assert.Equal("harbor", await factory.ThemeOfAsync(tenant.Id));
    }

    private void Start(string json, string environment = "Testing", IReadOnlyList<(string Name, string Value)>? themes = null)
    {
        using var server = Server(json, environment, themes);
        _ = server.Services;
    }

    private Exception StartFails(string json, string environment = "Testing", IReadOnlyList<(string Name, string Value)>? themes = null)
    {
        using var server = Server(json, environment, themes);
        return Unwrap(Assert.ThrowsAny<Exception>(() => server.Services));
    }

    // A second server on the shared database, which applies the file as it starts.
    private WebApplicationFactory<Program> Server(string json, string environment, IReadOnlyList<(string Name, string Value)>? themes = null)
    {
        var path = Path.Combine(Path.GetTempPath(), $"authserver-seed-{Guid.NewGuid():N}.json");
        File.WriteAllText(path, json);
        _files.Add(path);
        return factory.WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment(environment);
            builder.UseSetting("AuthServer:Seed:Path", path);
            foreach (var (name, value) in themes ?? [])
                builder.UseSetting($"AuthServer:{name}", value);
        });
    }

    // A variable of this process, as a container's environment would hold it; unique, since tests run in parallel.
    private (string Name, string Value) Variable(string value)
    {
        var name = $"AUTHSERVER_SEED_TEST_{Guid.NewGuid():N}";
        Environment.SetEnvironmentVariable(name, value);
        _variables.Add(name);
        return (name, value);
    }

    private static string NewSlug() => $"s{Guid.NewGuid():N}"[..20];

    private async Task<Tenant?> StoredTenantAsync(string slug)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindBySlugAsync(slug, Cancellation);
    }

    private static async Task<string?> ErrorAsync(HttpResponseMessage response)
    {
        using (response)
        {
            Assert.False(response.IsSuccessStatusCode);
            return (await AdminApi.ReadJsonAsync(response)).GetProperty("error").GetString();
        }
    }

    // The host's start wraps the seeder's exception.
    private static Exception Unwrap(Exception error)
    {
        for (var current = error; current is not null; current = current.InnerException)
        {
            if (current is SeedFileException)
                return current;
        }

        return error;
    }

    public void Dispose()
    {
        _files.ForEach(File.Delete);
        _variables.ForEach(name => Environment.SetEnvironmentVariable(name, null));
    }
}
