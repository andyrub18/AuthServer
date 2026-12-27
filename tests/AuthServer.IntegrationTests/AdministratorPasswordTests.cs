using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0011: in the console, each action that can take over or lock out another administrator (changing their address, sending them
/// a link, disabling or erasing them, and whether a second factor is required of them, ADR-0028) asks for the acting administrator's own password, every time. ADR-0012: so does inviting an
/// administrator, who could then do all of it. A stolen session alone can't. Inviting a user who isn't an administrator asks nothing
/// (<see cref="InvitationTests"/>).
/// </summary>
public sealed class AdministratorPasswordTests(AuthServerFactory factory)
{
    private const string Missing = "this action on another administrator asks for it";
    private const string Refusal = "or your account is locked for now. Nothing was changed.";
    private const string WrongPassword = "Not-my-Passw0rd";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static TheoryData<string> Actions => ["email_change", "link", "disable", "erase", "mfa_requirement"];

    [Theory]
    [MemberData(nameof(Actions))]
    public async Task Without_the_password_an_action_on_another_administrator_does_nothing(string action)
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;

        var response = await ActAsync(browser, action, other, password: null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(Missing, await response.Content.ReadAsStringAsync(Cancellation));
        await AssertUntouchedAsync(other);
    }

    [Theory]
    [MemberData(nameof(Actions))]
    public async Task A_wrong_password_is_refused_recorded_and_counted_toward_lockout(string action)
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var (administrator, me) = await SignInAsAdministratorAsync();
        using var browser = administrator;

        var response = await ActAsync(browser, action, other, WrongPassword);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains(Refusal, page);
        Assert.DoesNotContain(WrongPassword, page);
        await AssertUntouchedAsync(other);
        var refused = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(me.Id)),
            e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal((AuditActorTypes.User, me.Id.ToString(), AuditOutcomes.Failure, AuditReasons.WrongPassword),
            (refused.ActorType, refused.ActorId, refused.Outcome, refused.Reason));
        Assert.Equal(new Dictionary<string, string> { ["action"] = action, ["target"] = other.Id.ToString() }, AuditService.DataOf(refused));
        Assert.False(factory.Logs.Contains(WrongPassword));

        // The failure counts against the acting administrator alone: nobody can lock another administrator out this way.
        Assert.Equal(1, (await StoredAsync(me.Id))!.AccessFailedCount);
        Assert.Equal(0, (await StoredAsync(other.Id))!.AccessFailedCount);
    }

    public static TheoryData<string> PagesThatAsk => ["edit", "erase", "invite"];

    [Theory]
    [MemberData(nameof(PagesThatAsk))]
    public async Task A_password_in_the_query_string_is_ignored(string page)
    {
        // Rule 7: a password never travels in a URL, so a URL that carries one doesn't work.
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;
        var password = $"YourPassword={Uri.EscapeDataString(TestData.Password)}";
        var invited = $"{TestData.Unique("invited")}@example.test";
        var edit = EditPage(other.Id);
        var erase = factory.Tenant.Url($"Auth/Admin/Users/Erase/{other.Id}");
        var invite = factory.Tenant.Url("Auth/Admin/Users/Invite");

        var response = page switch
        {
            "edit" => await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable&{password}"),
            "erase" => await browser.PostWithTokenFromAsync(erase, $"{erase}?{password}"),
            _ => await browser.PostWithTokenFromAsync(invite, $"{invite}?{password}", ("Input.Email", invited), ("Input.Administrator", "true")),
        };

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(page == "invite" ? "inviting an administrator asks for it" : Missing, await response.Content.ReadAsStringAsync(Cancellation));
        await AssertUntouchedAsync(other);
        await AssertNotInvitedAsync(invited);
    }

    [Theory]
    [MemberData(nameof(Actions))]
    public async Task With_the_password_an_action_on_another_administrator_goes_through(string action)
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;

        var response = await ActAsync(browser, action, other, TestData.Password);

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var stored = await StoredAsync(other.Id);
        switch (action)
        {
            case "email_change":
                Assert.Equal(NewEmailOf(other), stored!.Email);
                break;
            case "link":
                Assert.Single(await LinksIssuedToAsync(other));
                break;
            case "disable":
                Assert.Equal(UserStatus.Disabled, stored!.Status);
                break;
            case "mfa_requirement":
                Assert.True(stored!.MfaRequired);
                break;
            default:
                Assert.Null(stored);
                break;
        }
    }

    [Fact]
    public async Task What_can_t_take_over_another_administrator_asks_for_nothing()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;
        var edit = EditPage(other.Id);

        // Their names, with the same address; ending their sessions; enabling them.
        var saved = await browser.SubmitFormAsync(edit, ("Input.Email", other.Email!), ("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"));
        var signedOut = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=EndSessions");
        await factory.UseAsync<UserAdminService, bool>(factory.Tenant, async users =>
        {
            await users.DisableAsync((await users.FindAsync(other.Id))!, Cancellation);
            return true;
        });
        var enabled = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Enable");

        Assert.Equal($"{edit}?done=saved", Oidc.PathOf(saved.Headers.Location!));
        Assert.Equal($"{edit}?done=signed_out", Oidc.PathOf(signedOut.Headers.Location!));
        Assert.Equal($"{edit}?done=enabled", Oidc.PathOf(enabled.Headers.Location!));
        Assert.Equal(("Grace", UserStatus.Active), await StoredAsync(other.Id) is { } stored ? (stored.FirstName, stored.Status) : default);
    }

    [Fact]
    public async Task Five_wrong_passwords_lock_the_administrator_and_then_the_right_one_is_refused_too()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var (administrator, me) = await SignInAsAdministratorAsync();
        using var browser = administrator;

        for (var attempt = 0; attempt < 5; attempt++)
            await ActAsync(browser, "disable", other, WrongPassword);
        var withTheRightOne = await ActAsync(browser, "disable", other, TestData.Password);

        Assert.Contains(Refusal, await withTheRightOne.Content.ReadAsStringAsync(Cancellation));
        await AssertUntouchedAsync(other);
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(me.Id));
        var locked = Assert.Single(events, e => e.Action == AuditActions.UserLockedOut);
        Assert.Equal((AuditActorTypes.User, me.Id.ToString()), (locked.ActorType, locked.ActorId));
        Assert.Equal(
            [.. Enumerable.Repeat(AuditReasons.WrongPassword, 5), AuditReasons.LockedOut],
            events.Where(e => e.Action == AuditActions.UserReauthenticationFailed).OrderBy(e => e.OccurredAt).Select(e => e.Reason));

        // Locked out of signing in again, but this session goes on.
        Assert.Equal(HttpStatusCode.OK, (await browser.GetAsync(EditPage(other.Id))).StatusCode);
    }

    [Fact]
    public async Task Inviting_an_administrator_without_the_password_invites_no_one()
    {
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;
        var email = $"{TestData.Unique("invited")}@example.test";

        var response = await InviteAdministratorAsync(browser, email, password: null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("inviting an administrator asks for it", await response.Content.ReadAsStringAsync(Cancellation));
        await AssertNotInvitedAsync(email);
    }

    [Fact]
    public async Task Inviting_an_administrator_with_a_wrong_password_is_refused_recorded_and_counted_toward_lockout()
    {
        var (administrator, me) = await SignInAsAdministratorAsync();
        using var browser = administrator;
        var email = $"{TestData.Unique("invited")}@example.test";

        var response = await InviteAdministratorAsync(browser, email, WrongPassword);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var page = await response.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains(Refusal, page);
        Assert.DoesNotContain(WrongPassword, page);
        await AssertNotInvitedAsync(email);
        var refused = Assert.Single(await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(me.Id)),
            e => e.Action == AuditActions.UserReauthenticationFailed);
        Assert.Equal((AuditActorTypes.User, me.Id.ToString(), AuditOutcomes.Failure, AuditReasons.WrongPassword),
            (refused.ActorType, refused.ActorId, refused.Outcome, refused.Reason));
        // Nobody was created, so there's no target.
        Assert.Equal(new Dictionary<string, string> { ["action"] = "invite_administrator" }, AuditService.DataOf(refused));
        Assert.Equal(1, (await StoredAsync(me.Id))!.AccessFailedCount);
    }

    [Fact]
    public async Task Inviting_an_administrator_with_the_password_sends_the_invitation()
    {
        var (administrator, _) = await SignInAsAdministratorAsync();
        using var browser = administrator;
        var email = $"{TestData.Unique("invited")}@example.test";

        var response = await InviteAdministratorAsync(browser, email, TestData.Password);

        Assert.Contains("Invitation sent", await response.Content.ReadAsStringAsync(Cancellation));
        var invited = await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email));
        Assert.True(invited!.IsAdministrator);
        Assert.NotNull(factory.Emails.LastSentTo(email));
    }

    private Task<HttpResponseMessage> InviteAdministratorAsync(TestBrowser browser, string email, string? password)
    {
        (string, string)[] withPassword = password is null ? [] : [("YourPassword", password)];
        return browser.SubmitFormAsync(factory.Tenant.Url("Auth/Admin/Users/Invite"),
            [("Input.Email", email), ("Input.Administrator", "true"), .. withPassword]);
    }

    private async Task AssertNotInvitedAsync(string email)
    {
        Assert.Null(await factory.UseAsync<UserAdminService, User?>(factory.Tenant, users => users.FindByEmailAsync(email)));
        Assert.Null(factory.Emails.LastSentTo(email));
    }

    private async Task<HttpResponseMessage> ActAsync(TestBrowser browser, string action, User other, string? password)
    {
        var edit = EditPage(other.Id);
        (string, string)[] withPassword = password is null ? [] : [("YourPassword", password)];
        return action switch
        {
            "email_change" => await browser.SubmitFormAsync(edit,
                [("Input.Email", NewEmailOf(other)), ("Input.FirstName", "Ada"), ("Input.LastName", "Lovelace"), .. withPassword]),
            "link" => await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=SendLink", [("purpose", "PasswordReset"), .. withPassword]),
            "disable" => await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=Disable", withPassword),
            "mfa_requirement" => await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RequireMfa", withPassword),
            _ => await browser.SubmitFormAsync(factory.Tenant.Url($"Auth/Admin/Users/Erase/{other.Id}"), withPassword),
        };
    }

    // Nothing an action would change: the address, the status, the requirement of a second factor, the row itself, and links.
    private async Task AssertUntouchedAsync(User other)
    {
        var stored = await StoredAsync(other.Id);
        Assert.NotNull(stored);
        Assert.Equal((other.Email, UserStatus.Active, false), (stored.Email, stored.Status, stored.MfaRequired));
        Assert.Empty(await LinksIssuedToAsync(other));
    }

    private Task<List<AuditEvent>> LinksIssuedToAsync(User user) =>
        factory.AuditEventsAsync(factory.Tenant, e => e.Action == AuditActions.UserLinkIssued && e.SubjectId == user.Id.ToString());

    private Task<User?> StoredAsync(Guid id) =>
        factory.UseAsync<UserManager<User>, User?>(factory.Tenant, users => users.FindByIdAsync(id.ToString()));

    private static string NewEmailOf(User user) => $"moved-{user.Id:N}@example.test";

    private string EditPage(Guid id) => factory.Tenant.Url($"Auth/Admin/Users/Edit/{id}");

    private async Task<(TestBrowser Browser, User Administrator)> SignInAsAdministratorAsync()
    {
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        return (browser, administrator);
    }
}
