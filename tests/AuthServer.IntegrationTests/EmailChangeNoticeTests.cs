using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0011: when someone else changes a user's verified email address, from the console or through the admin API, the old address is
/// told. The notice names neither the new address nor who changed it, and holds no link. Sending it is best effort.
/// </summary>
public sealed class EmailChangeNoticeTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Changing_a_verified_address_in_the_console_tells_the_old_address()
    {
        var tenant = await factory.CreateTenantAsync();
        var user = await factory.CreateUserAsync(tenant);
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, administrator.Email!, TestData.Password);
        var moved = $"{TestData.Unique("moved")}@example.test";

        var response = await browser.SubmitFormAsync(tenant.Url($"Auth/Admin/Users/Edit/{user.Id}"),
            ("Input.Email", moved), ("Input.FirstName", "Ada"), ("Input.LastName", "Lovelace"));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        var notice = factory.Emails.LastSentTo(user.Email!);
        Assert.NotNull(notice);
        Assert.Equal("Your email address was changed", notice.Subject);
        Assert.Contains("The email address of your account at Test tenant was changed on ", notice.TextBody);
        Assert.Contains("This address no longer signs you in", notice.HtmlBody);
        Assert.All([notice.TextBody, notice.HtmlBody], body =>
        {
            Assert.DoesNotContain(moved, body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(administrator.Email!, body, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("http", body, StringComparison.OrdinalIgnoreCase);
        });
        Assert.Equal("sent", await NoticeRecordedAsync(tenant, user));
    }

    [Fact]
    public async Task Changing_a_verified_address_through_the_admin_api_tells_the_old_address()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);

        var response = await ChangeThroughAdminApiAsync(user, $"{TestData.Unique("moved")}@example.test");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("Your email address was changed", factory.Emails.LastSentTo(user.Email!)?.Subject);
        Assert.Equal("sent", await NoticeRecordedAsync(factory.Tenant, user));
    }

    [Fact]
    public async Task An_unverified_old_address_is_told_nothing()
    {
        // It may not be the user's: an email there would tell a stranger that the account exists.
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);

        var response = await ChangeThroughAdminApiAsync(user, $"{TestData.Unique("moved")}@example.test");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Null(factory.Emails.LastSentTo(user.Email!));
        Assert.Equal("none", await NoticeRecordedAsync(factory.Tenant, user));
    }

    [Fact]
    public async Task A_notice_that_can_t_be_sent_leaves_the_change_in_place_and_logs_the_user_s_id_alone()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var moved = $"{TestData.Unique("moved")}@example.test";
        factory.Emails.Refuse(user.Email!);

        var response = await ChangeThroughAdminApiAsync(user, moved);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var stored = await factory.UseAsync<UserManager<User>, User?>(factory.Tenant, users => users.FindByIdAsync(user.Id.ToString()));
        Assert.Equal(moved, stored!.Email);
        Assert.Equal("failed", await NoticeRecordedAsync(factory.Tenant, user));
        Assert.True(factory.Logs.Contains($"The notice that user {user.Id}'s email address changed couldn't be sent"));
        Assert.False(factory.Logs.Contains(user.Email!));
    }

    [Fact]
    public async Task A_notice_that_times_out_leaves_the_change_its_answer_and_its_event_in_place()
    {
        // A sender built on HttpClient gives up with a TaskCanceledException: the change happened all the same.
        var user = await factory.CreateUserAsync(factory.Tenant);
        factory.Emails.Refuse(user.Email!, _ => new TaskCanceledException("The request was canceled due to the configured HttpClient.Timeout."));

        var response = await ChangeThroughAdminApiAsync(user, $"{TestData.Unique("moved")}@example.test");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("failed", await NoticeRecordedAsync(factory.Tenant, user));
    }

    [Fact]
    public async Task Dropping_the_connection_while_the_notice_goes_out_stops_neither_the_notice_nor_the_event()
    {
        // Once the address is changed, a caller that hangs up mustn't be able to keep the old address from hearing of it, nor the
        // change out of the audit trail.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var held = factory.Emails.Hold(user.Email!);
        using var connection = CancellationTokenSource.CreateLinkedTokenSource(Cancellation);

        var call = ChangeThroughAdminApiAsync(user, $"{TestData.Unique("moved")}@example.test", connection.Token);
        try
        {
            await held.Started.Task.WaitAsync(TimeSpan.FromSeconds(30), Cancellation);
            // The test server cancels the request's RequestAborted at once, but ends the call only once the server has answered.
            await connection.CancelAsync();
        }
        finally
        {
            // Always: the held send waits on nothing else, and would keep the shared server's request open.
            held.Released.TrySetResult();
        }

        try
        {
            await call;
        }
        catch (OperationCanceledException)
        {
            // The caller gave up: what matters is what the server did.
        }

        // The server saw the connection drop while the notice was going out; otherwise this test proves nothing.
        Assert.True(held.RequestAborted.IsCancellationRequested);
        Assert.Equal("sent", await NoticeRecordedAsync(factory.Tenant, user, waitForIt: true));
        Assert.Equal("Your email address was changed", factory.Emails.LastSentTo(user.Email!)?.Subject);
    }

    private async Task<HttpResponseMessage> ChangeThroughAdminApiAsync(User user, string email, CancellationToken? connection = null)
    {
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);
        return await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Patch, $"users/{user.Id}", new { email }, connection);
    }

    // waitForIt: the server goes on after a caller that hung up, so its event comes later; give it ten seconds.
    private async Task<string?> NoticeRecordedAsync(TestTenant tenant, User user, bool waitForIt = false)
    {
        for (var attempt = 0; ; attempt++)
        {
            var events = await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(user.Id));
            if (!waitForIt || attempt == 100 || events.Any(e => e.Action == AuditActions.UserUpdated))
            {
                var updated = Assert.Single(events, e => e.Action == AuditActions.UserUpdated);
                return AuditService.DataOf(updated).GetValueOrDefault("notice");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(100), Cancellation);
        }
    }
}
