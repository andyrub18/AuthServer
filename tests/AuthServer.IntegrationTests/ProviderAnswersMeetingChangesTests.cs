using System.Net;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0030, with ADR-0022's lock: a change to a user that lands while a provider's answer about them waits for their row. The answer
/// reads the user and their link again once it holds the row, so it signs in and links nobody by what it read before.
/// </summary>
public sealed class ProviderAnswersMeetingChangesTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>What an administrator or a back end does to the user while the answer waits.</summary>
    public enum Change
    {
        RemoveLink,

        /// <summary>An erasure's last step alone, which wipes the row. The whole of it takes the row twice (see the last test).</summary>
        Wipe,
        Disable,
        ChangeAddress,
    }

    [Theory]
    [InlineData(Change.RemoveLink, "provider_refused", AuditReasons.EmailNotTrusted)]
    [InlineData(Change.Wipe, "provider_refused", AuditReasons.EmailNotTrusted)]
    [InlineData(Change.Disable, "provider_refused", AuditReasons.Disabled)]
    public async Task A_linked_user_s_answer_that_waited_while_they_changed_opens_nothing(Change change, string problem, string reason)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var subject = TestData.Unique("sub");
        using var browser = factory.CreateBrowser();
        await browser.SignInWithProviderAsync(connection, connection.Person(user.Email!, subject));
        var link = Assert.Single(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        // The link alone lets them in: at the provider, their address is another one now, which counts for nothing here.
        using var later = factory.CreateBrowser();
        var answer = connection.Provider.SignIn(
            await later.GoToProviderAsync(connection), connection.Person("ada@elsewhere.example.test", subject));

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id, () => ApplyAsync(connection, user, change, link.Id), async () => response = await later.GetAsync(answer));

        await later.AssertNotSignedInAsync(connection, response!, problem);
        Assert.Equal(0, await factory.SessionCountAsync(connection.Tenant, user.Id));
        Assert.Contains(await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed), e => e.Reason == reason);
    }

    [Theory]
    [InlineData(Change.ChangeAddress, "no_account")]
    [InlineData(Change.Wipe, "no_account")]
    [InlineData(Change.Disable, "provider_refused")]
    public async Task An_address_that_was_someone_s_when_the_answer_came_links_no_one_once_it_is_not(Change change, string problem)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var answer = connection.Provider.SignIn(await browser.GoToProviderAsync(connection), connection.Person(user.Email!, null));

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id, () => ApplyAsync(connection, user, change), async () => response = await browser.GetAsync(answer));

        await browser.AssertNotSignedInAsync(connection, response!, problem);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        Assert.Equal(0, await factory.SessionCountAsync(connection.Tenant, user.Id));
    }

    // Their password was reset, or they signed out everywhere: the session that asked is over, and what it asked for with it.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_administrator_s_link_that_waited_while_their_sessions_ended_is_not_made(bool reset)
    {
        var tenant = await factory.CreateTenantAsync();
        var connection = await factory.ConnectAsync(tenant);
        var administrator = await factory.CreateUserAsync(tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SubmitFormAsync(
            tenant.Url("Auth/Account/Login?way=password"), ("Input.Email", administrator.Email!), ("Input.Password", TestData.Password));
        var there = Upstream.ProviderIn(
            await browser.SubmitFormAsync(tenant.Url($"Auth/Account/ExternalLoginAdd/{connection.Id}"), ("Password", TestData.Password)), connection);
        var answer = connection.Provider.SignIn(there, connection.Person(administrator.Email!, null));
        var secret = await WithUserAsync(tenant, administrator, (services, stored) =>
            services.GetRequiredService<ActionTokenService>().IssueAsync(stored, ActionPurpose.PasswordReset, cancellationToken: Cancellation));

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(administrator.Id,
            () => WithUserAsync(tenant, administrator, async (services, stored) => reset
                ? (await services.GetRequiredService<ActionTokenService>().UseAsync(secret, "another phrase entirely", Cancellation)).Succeeded
                : await services.GetRequiredService<SessionService>().EndAllAsync(stored, SessionEndCauses.User, Cancellation) > 0),
            async () => response = await browser.GetAsync(answer));

        Assert.Contains("problem=provider_refused", Oidc.PathOf(response!.Headers.Location!));
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, administrator.Id));
        Assert.DoesNotContain(
            await factory.AuditEventsAboutAsync(tenant, AuditSubject.User(administrator.Id)), e => e.Action == AuditActions.UserExternalLoginAdded);
    }

    // An erasure ends the sessions first, then wipes the row: the answer that waits goes in between, and what it made goes with the row.
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task An_answer_in_the_middle_of_an_erasure_leaves_no_session_and_no_link(bool linked)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        using var browser = factory.CreateBrowser();
        if (linked)
            await browser.SignInWithProviderAsync(connection, person);
        var answer = connection.Provider.SignIn(await browser.GoToProviderAsync(connection), person);

        HttpResponseMessage? response = null;
        await factory.QueueOnUserAsync(user.Id,
            () => WithUserAsync(connection.Tenant, user, (services, stored) => services.GetRequiredService<UserAdminService>().EraseAsync(stored, Cancellation)),
            async () => response = await browser.GetAsync(answer));

        // It did get in between: a session was opened, which the wipe took.
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf(response!.Headers.Location!));
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        Assert.Equal(HttpStatusCode.Redirect, (await browser.GetAsync(connection.Tenant.Url("Auth"))).StatusCode);
        await browser.AssertNotSignedInAsync(connection, await browser.UseProviderAsync(connection, person), "no_account");
    }

    private Task ApplyAsync(TestConnection connection, User user, Change change, Guid? linkId = null) =>
        WithUserAsync(connection.Tenant, user, async (services, stored) =>
        {
            var users = services.GetRequiredService<UserAdminService>();
            switch (change)
            {
                case Change.RemoveLink:
                    Assert.True(await services.GetRequiredService<ExternalLoginService>().RemoveAsync(stored, linkId!.Value));
                    break;
                case Change.Wipe:
                    Assert.True(await services.GetRequiredService<IUserErasureStore>().EraseAsync(stored.Id, TimeProvider.System.GetUtcNow(), Cancellation));
                    break;
                case Change.Disable:
                    await users.DisableAsync(stored, Cancellation);
                    break;
                case Change.ChangeAddress:
                    Assert.True((await users.UpdateAsync(stored, new UserChanges(Email: connection.NewEmail()), Cancellation)).Succeeded);
                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(change));
            }

            return true;
        });

    private Task<T> WithUserAsync<T>(TestTenant tenant, User user, Func<IServiceProvider, User, Task<T>> action) =>
        factory.UseAsync<IServiceProvider, T>(tenant, async services =>
            await action(services, (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(user.Id.ToString()))!));
}
