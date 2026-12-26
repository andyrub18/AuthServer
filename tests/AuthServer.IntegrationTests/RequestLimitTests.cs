using System.Net;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.IntegrationTests.Infrastructure;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0023 away from sign-in: forms that send emails, by IP address, and service clients' requests, by client. Users' own token
/// requests have no limit.
/// </summary>
public sealed class RequestLimitTests(AuthServerFactory factory)
{
    private const string Address = "198.51.100.1";

    [Fact]
    public async Task Forgot_password_and_registration_share_one_budget_per_address()
    {
        var tenant = await factory.CreateTenantAsync(SignUpMode.Open);
        var (asked, refused) = (await factory.CreateUserAsync(tenant), await factory.CreateUserAsync(tenant));
        await using var server = factory.WithLimits([("EmailRequestsPerIp:Permits", "2"), ("EmailRequestsPerIp:Window", "00:10:00")]);
        using var browser = AuthServerFactory.CreateBrowser(server, Address);
        Task<HttpResponseMessage> AskAsync(TestBrowser from, string email) =>
            from.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", email));
        Task<HttpResponseMessage> RegisterAsync(string email) => browser.SubmitFormAsync(tenant.Url("Auth/Account/Register"),
            ("Input.Email", email), ("Input.FirstName", "Ada"), ("Input.LastName", "Lovelace"));
        var (registered, unregistered) = ($"{TestData.Unique("new")}@example.test", $"{TestData.Unique("new")}@example.test");

        // A form that isn't valid asks for nothing.
        Assert.Equal(HttpStatusCode.OK, (await AskAsync(browser, "not-an-address")).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await AskAsync(browser, asked.Email!)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await RegisterAsync(registered)).StatusCode);

        // 2 per 10 minutes: one more every 5.
        await Limits.AssertLimitedAsync(await AskAsync(browser, refused.Email!), retryAfter: 300);
        await Limits.AssertLimitedAsync(await AskAsync(browser, Limits.Nobody), retryAfter: 300);
        await Limits.AssertLimitedAsync(await RegisterAsync(unregistered), retryAfter: 300);
        // An address already taken isn't told apart from a free one.
        await Limits.AssertLimitedAsync(await RegisterAsync(asked.Email!), retryAfter: 300);

        Assert.Empty(await factory.LinksOfAsync(tenant, refused.Id));
        await factory.Emails.WaitForAsync(asked.Email!);
        Assert.Single(factory.Emails.SentTo(registered));
        Assert.Empty(factory.Emails.SentTo(unregistered));
        using var elsewhere = AuthServerFactory.CreateBrowser(server, "198.51.100.2");
        Assert.Equal(HttpStatusCode.OK, (await AskAsync(elsewhere, refused.Email!)).StatusCode);
        var limited = Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.RequestLimited));
        Assert.Equal((AuditReasons.EmailRequests, AuditActorTypes.Anonymous, null), (limited.Reason, limited.ActorType, limited.SubjectId));
        Assert.Equal(IPAddress.Parse(Address), limited.IpAddress);
    }

    [Fact]
    public async Task A_service_clients_tokens_and_admin_api_requests_share_one_budget()
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateServiceClientAsync(tenant, AdminScopes.UsersRead);
        var other = await factory.CreateServiceClientAsync(tenant, AdminScopes.UsersRead);
        await using var server = factory.WithLimits([("RequestsPerServiceClient:Permits", "3")]);
        using var browser = AuthServerFactory.CreateBrowser(server);
        Task<HttpResponseMessage> CallAsync(string bearer) =>
            AdminApi.SendAsync(browser.Http, tenant, bearer, HttpMethod.Get, $"users/{Guid.NewGuid()}");

        var token = await Oidc.ClientCredentialsAsync(browser.Http, client, AdminScopes.UsersRead);
        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(token)).StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(token)).StatusCode);
        using var call = await CallAsync(token);
        using var tokenRequest = await Oidc.PostTokenRequestAsync(browser.Http, client,
            ("grant_type", GrantTypes.ClientCredentials), ("scope", AdminScopes.UsersRead));

        // 3 a minute: one more every 20 seconds.
        Assert.Equal(HttpStatusCode.TooManyRequests, call.StatusCode);
        Assert.Equal("rate_limited", await AdminApi.ProblemCodeAsync(call));
        Assert.Equal(HttpStatusCode.TooManyRequests, tokenRequest.StatusCode);
        Assert.Equal(Errors.TemporarilyUnavailable, (await AdminApi.ReadJsonAsync(tokenRequest)).GetProperty("error").GetString());
        Assert.All(new[] { call, tokenRequest }, response =>
        {
            Assert.Equal(TimeSpan.FromSeconds(20), response.Headers.RetryAfter?.Delta);
            Assert.True(response.Headers.CacheControl?.NoStore);
        });

        var othersToken = await Oidc.ClientCredentialsAsync(browser.Http, other, AdminScopes.UsersRead);
        Assert.Equal(HttpStatusCode.NotFound, (await CallAsync(othersToken)).StatusCode);
        var limited = Assert.Single(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.RequestLimited));
        Assert.Equal((AuditReasons.ClientRequests, AuditActorTypes.Client, client.ClientId, client.ClientId),
            (limited.Reason, limited.ActorType, limited.ActorId, limited.SubjectId));
    }

    [Fact]
    public async Task A_wrong_client_secret_never_counts_against_the_client()
    {
        var client = await factory.CreateServiceClientAsync(factory.Tenant, AdminScopes.UsersRead);
        await using var server = factory.WithLimits([("RequestsPerServiceClient:Permits", "1")]);
        using var browser = AuthServerFactory.CreateBrowser(server);

        for (var attempt = 0; attempt < 3; attempt++)
        {
            using var refused = await Oidc.PostTokenRequestAsync(browser.Http, client with { Secret = "not-the-secret-of-this-client-at-all" },
                ("grant_type", GrantTypes.ClientCredentials), ("scope", AdminScopes.UsersRead));
            Assert.Equal(HttpStatusCode.Unauthorized, refused.StatusCode);
        }

        Assert.NotEmpty(await Oidc.ClientCredentialsAsync(browser.Http, client, AdminScopes.UsersRead));
    }

    [Fact]
    public async Task Users_token_requests_have_no_limit()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Confidential);
        await using var server = factory.WithLimits(
            [("RequestsPerServiceClient:Permits", "1"), ("FailedSignInsPerIp:Permits", "1"), ("EmailRequestsPerIp:Permits", "1")]);
        using var browser = AuthServerFactory.CreateBrowser(server);
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, "openid offline_access", pkce, user.Email!, TestData.Password);

        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);
        for (var refresh = 0; refresh < 4; refresh++)
            tokens = await Oidc.RefreshAsync(browser.Http, client, tokens.RefreshToken!);

        Assert.Equal(HttpStatusCode.OK, await Oidc.UserInfoStatusAsync(browser.Http, factory.Tenant, tokens.AccessToken));
    }
}
