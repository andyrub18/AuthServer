using System.Net;
using AuthServer.Core;
using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The console's user pages (ADR-0004, ADR-0007): search with the terms in the body, changes, links, disabling, enabling and erasure. An
/// administrator manages every user of their tenant, administrators included, but can't disable or erase themselves.
/// </summary>
public sealed class ConsoleUsersTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    private string UsersPage => factory.Tenant.Url("Auth/Admin/Users");

    private string EditPage(Guid id) => factory.Tenant.Url($"Auth/Admin/Users/Edit/{id}");

    [Fact]
    public async Task A_search_posts_its_terms_and_matches_the_email_or_names_in_any_case()
    {
        var marker = TestData.Unique("needle");
        var match = await factory.CreateUserAsync(factory.Tenant, email: $"{marker}@example.test");
        var other = await factory.CreateUserAsync(factory.Tenant);
        using var administrator = await SignInAsAdministratorAsync();

        var response = await administrator.SubmitFormAsync(UsersPage, ("Search.Query", marker.ToUpperInvariant()));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains(match.Email!, page);
        Assert.DoesNotContain(other.Email!, page);
        Assert.Contains($"Users/Edit/{match.Id}", page);
        Assert.False(factory.Logs.Contains(marker), "A search term reached the logs.");
    }

    [Fact]
    public async Task A_search_term_in_the_url_filters_nothing()
    {
        var tenant = await factory.CreateTenantAsync();
        using var administrator = await SignInAsAdministratorAsync(tenant);
        var marker = TestData.Unique("url");
        var match = await factory.CreateUserAsync(tenant, email: $"{marker}@example.test");
        var other = await factory.CreateUserAsync(tenant);

        var page = await ReadAsync(await administrator.GetAsync(tenant.Url($"Auth/Admin/Users?Search.Query={marker}")));

        Assert.Contains(match.Email!, page);
        Assert.Contains(other.Email!, page);
    }

    [Fact]
    public async Task A_search_filters_by_status()
    {
        var marker = TestData.Unique("status");
        var active = await factory.CreateUserAsync(factory.Tenant, email: $"{marker}-active@example.test");
        var disabled = await factory.CreateUserAsync(factory.Tenant, email: $"{marker}-disabled@example.test");
        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
        {
            await users.DisableAsync((await users.FindAsync(disabled.Id))!, Cancellation);
            return true;
        });
        using var administrator = await SignInAsAdministratorAsync();

        var page = await ReadAsync(await administrator.SubmitFormAsync(UsersPage,
            ("Search.Query", marker), ("Search.Status", nameof(UserStatus.Disabled))));

        Assert.Contains(disabled.Email!, page);
        Assert.DoesNotContain(active.Email!, page);
    }

    [Fact]
    public async Task The_next_page_carries_on_after_the_last_user_shown()
    {
        var tenant = await factory.CreateTenantAsync();
        using var administrator = await SignInAsAdministratorAsync(tenant);
        var marker = TestData.Unique("page");
        var created = new List<string>();
        for (var i = 0; i < AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users.IndexModel.PageSize + 1; i++)
        {
            var email = $"{marker}-{i:D3}@example.test";
            var result = await factory.UseAsync<UserAdminService, AdminResult<User>>(tenant, users =>
                users.CreateAsync(new NewUser(email, null, null), Cancellation));
            Assert.True(result.Succeeded);
            created.Add(email);
        }

        var first = await ReadAsync(await administrator.SubmitFormAsync(tenant.Url("Auth/Admin/Users"), ("Search.Query", marker)));
        var next = NextCursor(first);
        var second = await ReadAsync(await administrator.SubmitFormAsync(tenant.Url("Auth/Admin/Users"),
            ("Search.Query", marker), ("Search.Cursor", next!)));

        Assert.Contains(created[^2], first);
        Assert.DoesNotContain(created[^1], first);
        Assert.Contains(created[^1], second);
        Assert.DoesNotContain(created[0], second);
        Assert.Null(NextCursor(second));
    }

    [Fact]
    public async Task An_administrator_changes_a_user_s_names_and_language()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var (administrator, admin) = await SignInAsAdministratorWithIdAsync();
        using var _ = administrator;

        var response = await administrator.SubmitFormAsync(EditPage(user.Id),
            ("Input.Email", user.Email!), ("Input.FirstName", "Grace"), ("Input.LastName", ""), ("Input.Language", "fr"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal($"{EditPage(user.Id)}?done=saved", Oidc.PathOf(response.Headers.Location!));
        var stored = await FindAsync(user.Id);
        Assert.Equal(("Grace", "", "fr", user.Email), (stored!.FirstName, stored.LastName, stored.Language, stored.Email));
        var updated = Assert.Single(await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.UserUpdated && e.SubjectId == user.Id.ToString()));
        Assert.Equal((AuditActorTypes.User, admin.Id.ToString()), (updated.ActorType, updated.ActorId));
        Assert.Contains("Saved.", await administrator.Http.GetStringAsync(EditPage(user.Id) + "?done=saved", Cancellation));
    }

    [Fact]
    public async Task A_new_email_from_the_console_is_unverified_and_ends_the_user_s_sessions()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        using var administrator = await SignInAsAdministratorAsync();
        var email = $"{TestData.Unique("moved")}@example.test";

        var response = await administrator.SubmitFormAsync(EditPage(user.Id),
            ("Input.Email", email), ("Input.FirstName", "Ada"), ("Input.LastName", "Lovelace"));

        Assert.Equal($"{EditPage(user.Id)}?done=email_changed", Oidc.PathOf(response.Headers.Location!));
        var stored = await FindAsync(user.Id);
        Assert.Equal((email, email, false), (stored!.Email, stored.UserName, stored.EmailConfirmed));
        Assert.Empty(await factory.UseAsync<SessionService, IReadOnlyList<Session>>(factory.Tenant, sessions => sessions.ListActiveAsync(user.Id, Cancellation)));
        var account = await browser.GetAsync(factory.Tenant.Url("Auth"));
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Login"), Oidc.PathOf(account.Headers.Location!));
    }

    [Fact]
    public async Task Another_user_s_email_is_refused_and_nothing_changes()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var other = await factory.CreateUserAsync(factory.Tenant);
        using var administrator = await SignInAsAdministratorAsync();

        var response = await administrator.SubmitFormAsync(EditPage(user.Id),
            ("Input.Email", other.Email!), ("Input.FirstName", "Changed"), ("Input.LastName", "Lovelace"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(UserAdminService.EmailTaken.Message, await ReadAsync(response));
        var stored = await FindAsync(user.Id);
        Assert.Equal((user.Email, "Ada"), (stored!.Email, stored.FirstName));
    }

    [Fact]
    public async Task A_disabled_user_can_t_sign_in_until_enabled_again()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var administrator = await SignInAsAdministratorAsync();
        var edit = EditPage(user.Id);

        var disabled = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable");

        Assert.Equal($"{edit}?done=disabled", Oidc.PathOf(disabled.Headers.Location!));
        Assert.Equal(UserStatus.Disabled, (await FindAsync(user.Id))!.Status);
        using (var refused = factory.CreateBrowser())
        {
            var signIn = await refused.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Login"),
                ("Input.Email", user.Email!), ("Input.Password", TestData.Password));
            Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
        }

        var enabled = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=Enable");

        Assert.Equal($"{edit}?done=enabled", Oidc.PathOf(enabled.Headers.Location!));
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
    }

    [Fact]
    public async Task An_administrator_manages_another_administrator()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var administrator = await SignInAsAdministratorAsync();
        var edit = EditPage(other.Id);

        // With their own password (ADR-0011): AdministratorPasswordTests covers the refusals.
        var response = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable", ("YourPassword", TestData.Password));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(UserStatus.Disabled, (await FindAsync(other.Id))!.Status);
    }

    [Fact]
    public async Task An_administrator_can_t_disable_or_erase_themselves()
    {
        var (administrator, admin) = await SignInAsAdministratorWithIdAsync();
        using var _ = administrator;
        var edit = EditPage(admin.Id);
        var erase = factory.Tenant.Url($"Auth/Admin/Users/Erase/{admin.Id}");

        var editPage = await ReadAsync(await administrator.GetAsync(edit));
        var disable = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable");
        var erased = await administrator.PostWithTokenFromAsync(edit, erase);

        Assert.DoesNotContain("handler=Disable", editPage);
        Assert.DoesNotContain("Users/Erase/", editPage);
        Assert.Equal(HttpStatusCode.OK, disable.StatusCode);
        Assert.Contains("You can&#x27;t disable your own account", await ReadAsync(disable));
        Assert.Equal(HttpStatusCode.OK, erased.StatusCode);
        Assert.Contains("You can&#x27;t erase your own account", await ReadAsync(erased));
        var stored = await FindAsync(admin.Id);
        Assert.Equal(UserStatus.Active, stored!.Status);
        Assert.Equal(HttpStatusCode.OK, (await administrator.GetAsync(UsersPage)).StatusCode);
    }

    [Fact]
    public async Task An_administrator_can_t_change_their_own_email_address()
    {
        var (administrator, admin) = await SignInAsAdministratorWithIdAsync();
        using var _ = administrator;
        var edit = EditPage(admin.Id);

        var page = await ReadAsync(await administrator.GetAsync(edit));
        var refused = await administrator.SubmitFormAsync(edit,
            ("Input.Email", $"{TestData.Unique("elsewhere")}@example.test"), ("Input.FirstName", "Ada"), ("Input.LastName", "Lovelace"));
        var renamed = await administrator.SubmitFormAsync(edit,
            ("Input.Email", admin.Email!.ToUpperInvariant()), ("Input.FirstName", "Augusta"), ("Input.LastName", "Lovelace"));

        Assert.Contains("readonly", page);
        Assert.Equal(HttpStatusCode.OK, refused.StatusCode);
        Assert.Contains("You can&#x27;t change your own email address", await ReadAsync(refused));
        Assert.Equal($"{edit}?done=saved", Oidc.PathOf(renamed.Headers.Location!));
        var stored = await FindAsync(admin.Id);
        Assert.Equal((admin.Email, true, "Augusta"), (stored!.Email, stored.EmailConfirmed, stored.FirstName));
        Assert.Equal(HttpStatusCode.OK, (await administrator.GetAsync(UsersPage)).StatusCode);
    }

    [Fact]
    public async Task An_unverified_account_gets_a_link_that_also_replaces_the_password()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var administrator = await SignInAsAdministratorAsync();
        var edit = EditPage(user.Id);

        var page = await ReadAsync(await administrator.GetAsync(edit));
        var sent = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "Invitation"));

        Assert.True(page.IndexOf("value=\"Invitation\"", StringComparison.Ordinal) < page.IndexOf("value=\"EmailVerification\"", StringComparison.Ordinal),
            "The link that also sets a password should come first.");
        Assert.Contains("verify the address and set a new password", page);
        Assert.Equal(HttpStatusCode.Redirect, sent.StatusCode);
        using var browser = factory.CreateBrowser();
        var link = factory.LinkSentTo(user.Email!);
        var used = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", "A-new-password-1"), ("Input.ConfirmPassword", "A-new-password-1"));
        Assert.True(used.IsSuccessStatusCode || used.StatusCode == HttpStatusCode.Redirect, $"The link was refused: {used.StatusCode}.");
        var stored = await FindAsync(user.Id);
        Assert.True(stored!.EmailConfirmed);
        Assert.False(await factory.UseAsync<Microsoft.AspNetCore.Identity.UserManager<User>, bool>(factory.Tenant, users =>
            users.CheckPasswordAsync(stored, TestData.Password)));
    }

    [Fact]
    public async Task An_invited_user_gets_their_invitation_again_and_nothing_else()
    {
        var email = $"{TestData.Unique("invited")}@example.test";
        var invited = (await factory.UseAsync<UserAdminService, AdminResult<User>>(factory.Tenant, users =>
            users.CreateAsync(new NewUser(email, null, null), Cancellation))).Value!;
        using var administrator = await SignInAsAdministratorAsync();
        var edit = EditPage(invited.Id);

        var page = await ReadAsync(await administrator.GetAsync(edit));
        var reset = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "PasswordReset"));
        Assert.Null(factory.Emails.LastSentTo(email));
        var sent = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "Invitation"));

        Assert.Contains("value=\"Invitation\"", page);
        Assert.DoesNotContain("value=\"PasswordReset\"", page);
        Assert.Equal(HttpStatusCode.OK, reset.StatusCode);
        Assert.Contains("This link doesn&#x27;t fit", await ReadAsync(reset));
        Assert.Equal($"{edit}?done=link_sent", Oidc.PathOf(sent.Headers.Location!));
        Assert.Equal("Set up your account", factory.Emails.LastSentTo(email)!.Subject);
        Assert.StartsWith(factory.Tenant.Url("Auth/Account/Action?token="), factory.LinkSentTo(email));
    }

    [Fact]
    public async Task An_active_user_gets_a_password_link_and_a_disabled_user_none()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var administrator = await SignInAsAdministratorAsync();
        var edit = EditPage(user.Id);

        var sent = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "PasswordReset"));
        Assert.Equal(HttpStatusCode.Redirect, sent.StatusCode);
        Assert.Equal("Set a new password", factory.Emails.LastSentTo(user.Email!)!.Subject);

        await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable");
        var link = factory.LinkSentTo(user.Email!);
        var refused = await administrator.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", ("purpose", "PasswordReset"));

        Assert.Equal(HttpStatusCode.OK, refused.StatusCode);
        Assert.Contains("The user is disabled", await ReadAsync(refused));
        Assert.Equal(link, factory.LinkSentTo(user.Email!));
    }

    [Fact]
    public async Task Erasing_from_the_console_wipes_the_user_after_a_confirmation()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var (administrator, admin) = await SignInAsAdministratorWithIdAsync();
        using var _ = administrator;
        var erase = factory.Tenant.Url($"Auth/Admin/Users/Erase/{user.Id}");

        var confirm = await ReadAsync(await administrator.GetAsync(erase));
        Assert.Contains(user.Email!, confirm);
        Assert.NotNull(await FindAsync(user.Id));

        var response = await administrator.SubmitFormAsync(erase);

        Assert.Equal($"{UsersPage}?done=erased", Oidc.PathOf(response.Headers.Location!));
        Assert.Null(await FindAsync(user.Id));
        var row = await factory.UseAsync<AuthServerDbContext, User>(factory.Tenant, db =>
            db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter]).AsNoTracking().SingleAsync(u => u.Id == user.Id, Cancellation));
        Assert.Null(row.Email);
        Assert.NotNull(row.DeletedAt);
        var deleted = Assert.Single(await factory.AuditEventsAsync(factory.Tenant,
            e => e.Action == AuditActions.UserDeleted && e.SubjectId == user.Id.ToString()));
        Assert.Equal((AuditActorTypes.User, admin.Id.ToString()), (deleted.ActorType, deleted.ActorId));
        Assert.Equal(HttpStatusCode.NotFound, (await administrator.GetAsync(EditPage(user.Id))).StatusCode);
    }

    [Fact]
    public async Task Another_tenant_s_users_aren_t_found_in_the_console()
    {
        var other = await factory.CreateTenantAsync();
        var theirs = await factory.CreateUserAsync(other);
        using var administrator = await SignInAsAdministratorAsync();
        var edit = EditPage(theirs.Id);
        var erase = factory.Tenant.Url($"Auth/Admin/Users/Erase/{theirs.Id}");

        Assert.Equal(HttpStatusCode.NotFound, (await administrator.GetAsync(edit)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await administrator.GetAsync(erase)).StatusCode);
        var posts = new[]
        {
            await administrator.PostWithTokenFromAsync(UsersPage, edit, ("Input.Email", theirs.Email!), ("Input.FirstName", "Mine")),
            await administrator.PostWithTokenFromAsync(UsersPage, $"{edit}?handler=Disable"),
            await administrator.PostWithTokenFromAsync(UsersPage, $"{edit}?handler=Enable"),
            await administrator.PostWithTokenFromAsync(UsersPage, $"{edit}?handler=EndSessions"),
            await administrator.PostWithTokenFromAsync(UsersPage, $"{edit}?handler=SendLink", ("purpose", "PasswordReset")),
            await administrator.PostWithTokenFromAsync(UsersPage, erase),
        };

        Assert.All(posts, response => Assert.Equal(HttpStatusCode.NotFound, response.StatusCode));
        var stored = await factory.UseAsync<UserAdminService, User?>(other, users => users.FindAsync(theirs.Id));
        Assert.Equal(("Ada", UserStatus.Active), (stored!.FirstName, stored.Status));
        Assert.Null(factory.Emails.LastSentTo(theirs.Email!));
    }

    [Fact]
    public async Task The_user_pages_need_an_administrator_and_an_antiforgery_token()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var regular = await factory.CreateUserAsync(factory.Tenant);
        using var regularBrowser = factory.CreateBrowser();
        await regularBrowser.SignInAsync(factory.Tenant, regular.Email!, TestData.Password);
        using var administrator = await SignInAsAdministratorAsync();
        var erase = factory.Tenant.Url($"Auth/Admin/Users/Erase/{user.Id}");

        var asRegular = await regularBrowser.PostWithTokenFromAsync(factory.Tenant.Url("Auth"), erase);
        var withoutToken = await administrator.Http.PostAsync(erase, new FormUrlEncodedContent([]), Cancellation);

        Assert.StartsWith(factory.Tenant.Url("Auth/Account/AccessDenied"), Oidc.PathOf(asRegular.Headers.Location!));
        Assert.Equal(HttpStatusCode.BadRequest, withoutToken.StatusCode);
        Assert.NotNull(await FindAsync(user.Id));
    }

    private Task<User?> FindAsync(Guid id) => factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindAsync(id));

    private async Task<TestBrowser> SignInAsAdministratorAsync(TestTenant? tenant = null) =>
        (await SignInAsAdministratorWithIdAsync(tenant)).Browser;

    private async Task<(TestBrowser Browser, User Administrator)> SignInAsAdministratorWithIdAsync(TestTenant? tenant = null)
    {
        tenant ??= factory.Tenant;
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        return (browser, administrator);
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);

    private static string? NextCursor(string page)
    {
        var match = System.Text.RegularExpressions.Regex.Match(page, "name=\"Search.Cursor\" value=\"([0-9a-f-]+)\"");
        return match.Success ? match.Groups[1].Value : null;
    }
}
