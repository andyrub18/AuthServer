using System.Net;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0026: administrators see how many passkeys a user has, never the names the user gave them, and one reset removes them with the
/// authenticator app, in the console and through the admin API.
/// </summary>
public sealed class PasskeyAdministrationTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_console_counts_a_user_s_passkeys_and_removes_them_all_with_their_sessions()
    {
        // No authenticator app: the section shows for the passkeys alone.
        var user = await factory.CreateUserAsync(factory.Tenant);
        var name = TestData.Unique("Private name");
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id, name);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var ids = (await factory.PasskeysOfAsync(factory.Tenant, user.Id)).Select(one => one.Id.ToString()).Order().ToList();
        using var userBrowser = factory.CreateBrowser();
        await userBrowser.UsePasskeyAsync(factory.Tenant, passkey);
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}");
        var page = await browser.Http.GetStringAsync(edit, Cancellation);
        Assert.Matches("<dt>Passkeys</dt>\\s*<dd>2</dd>", page);
        Assert.Contains("handler=RemoveMfa", page);
        Assert.DoesNotContain(name, page);

        var response = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa");

        Assert.Equal($"{edit}?done=mfa_removed", Oidc.PathOf(response.Headers.Location!));
        Assert.Empty(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        Assert.Equal(0, await factory.SessionCountAsync(factory.Tenant, user.Id));
        Assert.Contains(Passkeys.Refused, await (await userBrowser.UsePasskeyAsync(factory.Tenant, passkey)).Content.ReadAsStringAsync(Cancellation));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        var removed = events.Where(e => e.Action == AuditActions.UserPasskeyRemoved).ToList();
        Assert.Equal(ids, removed.Select(e => AuditService.DataOf(e)["passkey_id"]).Order());
        Assert.All(removed, e => Assert.Equal(administrator.Id.ToString(), e.ActorId));
        // There was no app to remove.
        Assert.DoesNotContain(events, e => e.Action == AuditActions.UserMfaRemoved);
        Assert.DoesNotContain("handler=RemoveMfa", await browser.Http.GetStringAsync(edit, Cancellation));
    }

    [Fact]
    public async Task A_reset_that_fails_once_the_passkeys_are_gone_has_ended_the_sessions_already()
    {
        var failure = new FailingSecondLock();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services =>
        {
            var store = services.Last(service => service.ServiceType == typeof(IUserLockStore)).ImplementationType!;
            services.AddScoped<IUserLockStore>(provider => failure.Around((IUserLockStore)ActivatorUtilities.CreateInstance(provider, store)));
        }));
        var user = await factory.CreateUserAsync(factory.Tenant);
        var passkey = await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        using var lost = AuthServerFactory.CreateBrowser(server);
        await lost.UsePasskeyAsync(factory.Tenant, passkey);
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var (edit, account) = (factory.Tenant.Url($"Auth/Admin/Users/Edit/{user.Id}"), factory.Tenant.Url("Auth"));
        Assert.Equal(HttpStatusCode.OK, (await lost.GetAsync(account)).StatusCode);

        failure.Arm();
        var response = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa");

        Assert.True(failure.Happened);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Empty(await factory.PasskeysOfAsync(factory.Tenant, user.Id));
        Assert.Equal(HttpStatusCode.Redirect, (await lost.GetAsync(account)).StatusCode);
    }

    // The database goes away between the first change that holds the user's row and the second.
    private sealed class FailingSecondLock
    {
        private int _left = -1;

        public bool Happened => _left == 0;

        public void Arm() => _left = 2;

        public IUserLockStore Around(IUserLockStore store) => new Store(this, store);

        private sealed class Store(FailingSecondLock failure, IUserLockStore store) : IUserLockStore
        {
            public Task<T> RunLockedAsync<T>(User user, Func<Task<T>> work, CancellationToken cancellationToken = default) =>
                failure._left > 0 && --failure._left == 0
                    ? throw new TimeoutException("The database is gone.")
                    : store.RunLockedAsync(user, work, cancellationToken);
        }
    }

    [Fact]
    public async Task Removing_another_administrator_s_passkeys_asks_for_one_s_own_password()
    {
        var other = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        await factory.AddPasskeyAsync(factory.Tenant, other.Id);
        var administrator = await factory.CreateUserAsync(factory.Tenant, isAdministrator: true);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, administrator.Email!, TestData.Password);
        var edit = factory.Tenant.Url($"Auth/Admin/Users/Edit/{other.Id}");

        var without = await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa");
        Assert.Contains("this action on another administrator asks for it", await without.Content.ReadAsStringAsync(Cancellation));
        Assert.Single(await factory.PasskeysOfAsync(factory.Tenant, other.Id));

        await browser.PostWithTokenFromAsync(edit, $"{edit}?handler=RemoveMfa", ("YourPassword", TestData.Password));

        Assert.Empty(await factory.PasskeysOfAsync(factory.Tenant, other.Id));
    }

    [Fact]
    public async Task The_admin_API_counts_passkeys_wherever_it_shows_a_user_and_resets_them()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        await factory.SetUpAuthenticatorAsync(factory.Tenant, user.Id);
        var name = TestData.Unique("Private name");
        await factory.AddPasskeyAsync(factory.Tenant, user.Id, name);
        await factory.AddPasskeyAsync(factory.Tenant, user.Id);
        var service = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersManage);
        using var browser = factory.CreateBrowser();
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, AdminScopes.UsersManage);

        async Task<JsonElement> SendAsync(HttpMethod method, string path, object? body = null)
        {
            var response = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, method, path, body);
            var json = await response.Content.ReadAsStringAsync(Cancellation);
            Assert.True(response.IsSuccessStatusCode, json);
            Assert.DoesNotContain(name, json);
            return JsonSerializer.Deserialize<JsonElement>(json);
        }

        static int Count(JsonElement json) => json.GetProperty("passkeyCount").GetInt32();
        Assert.Equal(2, Count(await SendAsync(HttpMethod.Get, $"users/{user.Id}")));
        Assert.Equal(2, Count(Assert.Single((await SendAsync(HttpMethod.Post, "users/lookup", new { email = user.Email })).GetProperty("items").EnumerateArray())));
        Assert.Equal(2, Count(Assert.Single((await SendAsync(HttpMethod.Post, "users/search", new { query = user.Email })).GetProperty("items").EnumerateArray())));
        Assert.Equal(2, Count(await SendAsync(HttpMethod.Patch, $"users/{user.Id}", new { firstName = "Augusta" })));
        Assert.Equal(0, Count(await SendAsync(HttpMethod.Post, "users", new { email = $"{TestData.Unique("new")}@example.test" })));

        var reset = await AdminApi.SendAsync(browser.Http, factory.Tenant, token, HttpMethod.Post, $"users/{user.Id}/mfa/reset");

        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        var after = await SendAsync(HttpMethod.Get, $"users/{user.Id}");
        Assert.Equal((0, false), (Count(after), after.GetProperty("mfaEnabled").GetBoolean()));
        var events = await factory.AuditEventsAboutAsync(factory.Tenant, AuditSubject.User(user.Id));
        Assert.Single(events, e => e.Action == AuditActions.UserMfaRemoved);
        Assert.Equal(2, events.Count(e => e.Action == AuditActions.UserPasskeyRemoved && e.ActorType == AuditActorTypes.Client));
    }
}
