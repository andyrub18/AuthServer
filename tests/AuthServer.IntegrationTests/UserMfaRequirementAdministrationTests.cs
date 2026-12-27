using System.Net;
using System.Text;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0028: a product's back end, through the admin API, and a tenant's administrators, in the console, say of whom a second factor is
/// required. Never of an administrator through the API, and never of oneself. What it does is <see cref="UserMfaRequirementTests"/>'s;
/// the password asked for another administrator is <see cref="AdministratorPasswordTests"/>'s (<c>mfa_requirement</c>).
/// </summary>
public sealed class UserMfaRequirementAdministrationTests(AuthServerFactory factory)
{
    private const string ByTheUser = "<dd>Required by this user&#x27;s own setting</dd>";
    private const string ByTheTenant = "<dd>Required by the tenant</dd>";
    private const string ByBoth = "<dd>Required by the tenant, and by this user&#x27;s own setting</dd>";
    private const string ByNeither = "<dd>Not required</dd>";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string InvitePage => factory.Tenant.Url("Auth/Admin/Users/Invite");

    private string EditPage(Guid id) => factory.Tenant.Url($"Auth/Admin/Users/Edit/{id}");

    [Fact]
    public async Task The_admin_API_creates_a_user_with_the_requirement_or_without_it()
    {
        var token = await TokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var with = await CreateAsync(browser, token, new { email = NewEmail(), mfaRequired = true });
        var without = await CreateAsync(browser, token, new { email = NewEmail() });

        Assert.True(with.GetProperty("mfaRequired").GetBoolean());
        Assert.False(without.GetProperty("mfaRequired").GetBoolean());
        Assert.True((await StoredAsync(IdOf(with))).MfaRequired);
        Assert.False((await StoredAsync(IdOf(without))).MfaRequired);
        Assert.Equal(new Dictionary<string, string> { ["mfa_required"] = "true" },
            AuditService.DataOf(await EventAsync(IdOf(with), AuditActions.UserCreated)));
        Assert.Empty(AuditService.DataOf(await EventAsync(IdOf(without), AuditActions.UserCreated)));
    }

    [Fact]
    public async Task The_admin_API_turns_it_on_and_off_and_each_event_says_which()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await TokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();

        var on = await PatchAsync(browser, token, user.Id, """{"mfaRequired":true}""");
        var again = await PatchAsync(browser, token, user.Id, """{"mfaRequired":true}""");
        var renamed = await PatchAsync(browser, token, user.Id, """{"firstName":"Grace"}""");
        var off = await PatchAsync(browser, token, user.Id, """{"lastName":"Hopper","mfaRequired":false}""");

        Assert.Equal([true, true, true, false], new[] { on, again, renamed, off }.Select(answer => answer.GetProperty("mfaRequired").GetBoolean()));
        Assert.False((await StoredAsync(user.Id)).MfaRequired);
        var updates = (await EventsAsync(user.Id)).Where(e => e.Action == AuditActions.UserUpdated).OrderBy(e => e.OccurredAt).ToList();
        // The second one changed nothing, so it isn't there. A name's new value never is.
        Assert.Equal(
            [
                new Dictionary<string, string> { ["fields"] = "mfa_required", ["mfa_required"] = "true" },
                new Dictionary<string, string> { ["fields"] = "first_name" },
                new Dictionary<string, string> { ["fields"] = "last_name mfa_required", ["mfa_required"] = "false" },
            ],
            updates.Select(AuditService.DataOf));
        Assert.All(updates, e => Assert.Equal(AuditActorTypes.Client, e.ActorType));
    }

    [Fact]
    public async Task The_admin_API_changes_it_with_a_new_address_in_one_request()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await TokenAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var email = NewEmail();

        var changed = await PatchAsync(browser, token, user.Id, $$"""{"email":"{{email}}","mfaRequired":true}""");

        Assert.Equal((email, true), (changed.GetProperty("email").GetString(), changed.GetProperty("mfaRequired").GetBoolean()));
        var stored = await StoredAsync(user.Id);
        Assert.Equal((email, true), (stored.Email, stored.MfaRequired));
        var data = AuditService.DataOf(await EventAsync(user.Id, AuditActions.UserUpdated));
        Assert.Equal(("email mfa_required", "true"), (data["fields"], data["mfa_required"]));
        Assert.Contains("notice", data.Keys);
    }

    [Fact]
    public async Task The_admin_API_shows_the_user_s_own_setting_wherever_it_shows_a_user()
    {
        // The tenant requires it of everyone: what a client reads is still what it can write.
        var tenant = await factory.CreateTenantRequiringMfaAsync();
        var with = await factory.CreateUserAsync(tenant);
        var without = await factory.CreateUserAsync(tenant);
        await factory.RequireMfaOfAsync(tenant, with.Id);
        var token = await TokenAsync(tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        async Task<JsonElement> ReadAsync(HttpMethod method, string path, object? body = null) =>
            await AdminApi.ReadJsonAsync(await AdminApi.SendAsync(browser.Http, tenant, token, method, path, body));

        foreach (var (user, expected) in new[] { (with, true), (without, false) })
        {
            var read = await ReadAsync(HttpMethod.Get, $"users/{user.Id}");
            var found = (await ReadAsync(HttpMethod.Post, "users/lookup", new { email = user.Email })).GetProperty("items")[0];
            var listed = (await ReadAsync(HttpMethod.Post, "users/search", new { })).GetProperty("items").EnumerateArray()
                .Single(item => IdOf(item) == user.Id);
            Assert.All([read, found, listed], answer => Assert.Equal(expected, answer.GetProperty("mfaRequired").GetBoolean()));
        }
    }

    [Fact]
    public async Task Requiring_it_needs_the_manage_scope()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var token = await TokenAsync(factory.Tenant, AdminScopes.UsersRead);
        using var browser = factory.CreateBrowser();

        var response = await AdminApi.SendAsync(
            browser.Http, factory.Tenant, token, HttpMethod.Patch, $"users/{user.Id}", Json("""{"mfaRequired":true}"""));

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False((await StoredAsync(user.Id)).MfaRequired);
    }

    [Fact]
    public async Task The_console_requires_it_of_a_user_and_then_no_longer()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var (browser, administrator) = await SignInAsAdministratorAsync();
        using var _ = browser;
        var edit = EditPage(user.Id);
        var before = await PageAsync(browser, edit);

        var on = await browser.PressAsync(before, "Require two-step sign-in");
        var required = await PageAsync(browser, Oidc.PathOf(on.Headers.Location!));
        Assert.True((await StoredAsync(user.Id)).MfaRequired);
        var off = await browser.PressAsync(required, "No longer require it");
        var after = await PageAsync(browser, Oidc.PathOf(off.Headers.Location!));

        Assert.Contains(ByNeither, before);
        Assert.Contains(ByTheUser, required);
        Assert.Contains("Two-step sign-in is now required of this user.", required);
        Assert.Contains(ByNeither, after);
        Assert.Contains("This user no longer has a requirement of their own.", after);
        Assert.False((await StoredAsync(user.Id)).MfaRequired);
        var updates = (await EventsAsync(user.Id)).Where(e => e.Action == AuditActions.UserUpdated).OrderBy(e => e.OccurredAt).ToList();
        Assert.Equal(["true", "false"], updates.Select(e => AuditService.DataOf(e)["mfa_required"]));
        Assert.All(updates, e => Assert.Equal((AuditActorTypes.User, administrator.Id.ToString()), (e.ActorType, e.ActorId)));
    }

    [Fact]
    public async Task The_console_says_who_requires_it()
    {
        var tenant = await factory.CreateTenantAsync();
        var admin = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var authenticator = await factory.SetUpAuthenticatorAsync(tenant, admin.Id);
        await factory.RequireMfaAsync(tenant, required: true);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(tenant, admin.Email!, Totp.Code(authenticator.Key, 1));
        var edit = tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");

        var byTheTenant = await PageAsync(browser, edit);
        await factory.RequireMfaOfAsync(tenant, user.Id);
        var byBoth = await PageAsync(browser, edit);

        Assert.Contains(ByTheTenant, byTheTenant);
        Assert.Contains(ByBoth, byBoth);
    }

    [Fact]
    public async Task Saving_a_user_s_names_in_the_console_leaves_it_as_it_was()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var (browser, _) = await SignInAsAdministratorAsync();
        using var __ = browser;
        await factory.RequireMfaOfAsync(factory.Tenant, user.Id);

        // A field added by hand changes nothing either: the requirement isn't this form's.
        var saved = await browser.SubmitFormAsync(EditPage(user.Id), ("Input.Email", user.Email!), ("Input.FirstName", "Grace"),
            ("Input.LastName", "Hopper"), ("Input.MfaRequired", "false"), ("MfaRequired", "false"));

        Assert.Equal($"{EditPage(user.Id)}?done=saved", Oidc.PathOf(saved.Headers.Location!));
        var stored = await StoredAsync(user.Id);
        Assert.Equal(("Grace", true), (stored.FirstName, stored.MfaRequired));
    }

    [Fact]
    public async Task No_longer_requiring_it_of_another_administrator_asks_for_one_s_own_password_and_code()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        await factory.RequireMfaOfAsync(factory.Tenant, other.Id);
        var admin = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var authenticator = await factory.SetUpAuthenticatorAsync(factory.Tenant, admin.Id);
        using var browser = factory.CreateBrowser();
        await browser.SignInWithCodeAsync(factory.Tenant, admin.Email!, Totp.Code(authenticator.Key, 1));
        var edit = EditPage(other.Id);

        Task<HttpResponseMessage> StopAsync(params (string, string)[] typed) =>
            browser.PostWithTokenFromAsync(edit, $"{edit}?handler=StopRequiringMfa", typed);
        var nothing = await ReadAsync(await StopAsync());
        var passwordOnly = await ReadAsync(await StopAsync(("YourPassword", TestData.Password)));
        Assert.True((await StoredAsync(other.Id)).MfaRequired);
        var both = await StopAsync(("YourPassword", TestData.Password), ("YourCode", Totp.Code(authenticator.Key, 2)));

        Assert.Contains("this action on another administrator asks for it", nothing);
        Assert.Contains("Type a code from your authenticator app, or a recovery code, with your password", passwordOnly);
        Assert.Equal($"{edit}?done=mfa_not_required", Oidc.PathOf(both.Headers.Location!));
        Assert.False((await StoredAsync(other.Id)).MfaRequired);
    }

    [Theory]
    [InlineData("RequireMfa", false)]
    [InlineData("StopRequiringMfa", true)]
    public async Task An_administrator_can_t_change_their_own(string handler, bool required)
    {
        // Signed in with a passkey, so that the requirement leaves their session.
        var admin = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, admin.Id);
        await factory.RequireMfaOfAsync(factory.Tenant, admin.Id, required);
        using var browser = factory.CreateBrowser();
        await browser.UsePasskeyAsync(factory.Tenant, passkey);
        var edit = EditPage(admin.Id);

        var page = await PageAsync(browser, edit);
        var response = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler={handler}", ("YourPassword", TestData.Password));

        Assert.Contains(required ? ByTheUser : ByNeither, page);
        Assert.DoesNotContain("RequireMfa", page);
        Assert.DoesNotContain("StopRequiringMfa", page);
        Assert.Contains("You can&#x27;t change whether two-step sign-in is required of you", await ReadAsync(response));
        Assert.Equal(required, (await StoredAsync(admin.Id)).MfaRequired);
    }

    [Fact]
    public async Task An_invitation_can_come_with_it_for_a_user_and_for_an_administrator()
    {
        var (browser, _) = await SignInAsAdministratorAsync();
        using var __ = browser;
        var (user, administrator, without) = (NewEmail(), NewEmail(), NewEmail());

        await browser.SubmitFormAsync(InvitePage, ("Input.Email", user), ("Input.MfaRequired", "true"));
        await browser.SubmitFormAsync(InvitePage, ("Input.Email", administrator), ("Input.MfaRequired", "true"),
            ("Input.Administrator", "true"), ("YourPassword", TestData.Password));
        await browser.SubmitFormAsync(InvitePage, ("Input.Email", without));

        Assert.Equal((true, false), await InvitedAsync(user));
        Assert.Equal((true, true), await InvitedAsync(administrator));
        Assert.Equal((false, false), await InvitedAsync(without));

        async Task<(bool Required, bool Administrator)> InvitedAsync(string email)
        {
            var invited = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
            return (invited!.MfaRequired, invited.IsAdministrator);
        }
    }

    private static string NewEmail() => $"{TestData.Unique("invited")}@example.test";

    private static Guid IdOf(JsonElement user) => user.GetProperty("id").GetGuid();

    private async Task<JsonElement> CreateAsync(TestBrowser browser, string token, object body)
    {
        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, "users", body);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return await AdminApi.ReadJsonAsync(response);
    }

    private async Task<JsonElement> PatchAsync(TestBrowser browser, string token, Guid id, string json)
    {
        var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Patch, $"users/{id}", Json(json));
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        return await AdminApi.ReadJsonAsync(response);
    }

    private async Task<User> StoredAsync(Guid id) => (await factory.StoredUserAsync(factory.Tenant, id))!;

    private Task<List<AuditEvent>> EventsAsync(Guid id) => factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(id));

    private async Task<AuditEvent> EventAsync(Guid id, string action) => Assert.Single(await EventsAsync(id), e => e.Action == action);

    private async Task<(TestBrowser Browser, User Administrator)> SignInAsAdministratorAsync()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        return (browser, administrator);
    }

    private async Task<string> TokenAsync(TestTenant tenant, string scope)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scope);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, scope);
    }

    private static Task<string> PageAsync(TestBrowser browser, string url) => browser.Http.GetStringAsync(url, Cancellation);

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");
}
