using System.Net;
using System.Net.Sockets;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.TestHost;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0030: what AuthServer asks a tenant's provider, and every answer it refuses. The protocol is ASP.NET Core's own handler's: these
/// tests are about what AuthServer sets on it and adds to it.
/// </summary>
public sealed class ProviderProtocolTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_provider_is_asked_for_a_code_with_PKCE_and_a_nonce_and_never_told_the_address()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var email = connection.NewEmail();
        using var browser = factory.CreateBrowser();

        var address = Upstream.ProviderIn(await browser.TypeAddressAsync(connection.Tenant, email), connection);

        var request = QueryHelpers.ParseQuery(address.Query);
        Assert.Equal(("code", "S256", "openid profile email"),
            (request["response_type"].ToString(), request["code_challenge_method"].ToString(), request["scope"].ToString()));
        Assert.Equal("https://localhost" + connection.Callback, request["redirect_uri"].ToString());
        Assert.All(new[] { "state", "nonce", "code_challenge" }, name => Assert.NotEmpty(request[name].ToString()));
        Assert.All(new[] { "login_hint", "prompt", "client_secret", "response_mode" }, name => Assert.False(request.ContainsKey(name), name));
        Assert.DoesNotContain(connection.Domain, WebUtility.UrlDecode(address.Query));
    }

    [Theory]
    [InlineData(ConnectionKind.Oidc, "login")]
    [InlineData(ConnectionKind.Entra, "login")]
    [InlineData(ConnectionKind.Google, "select_account")]
    public async Task An_app_that_asks_for_a_fresh_sign_in_gets_one_asked_of_the_provider(ConnectionKind kind, string prompt)
    {
        var tenant = await factory.CreateTenantAsync();
        var client = await factory.CreateClientAsync(tenant, Core.Clients.ClientType.Public);
        var connection = await factory.ConnectAsync(tenant, kind);
        using var browser = factory.CreateBrowser();
        var pages = new List<string?>();

        foreach (var asked in new[] { "login", null })
        {
            var login = Oidc.PathOf((await browser.GetAsync(Oidc.AuthorizeUrl(client, "openid", Pkce.Create(), asked))).Headers.Location!);
            var address = await browser.GoToProviderAsync(connection, login);
            pages.Add(QueryHelpers.ParseQuery(address.Query).GetValueOrDefault("prompt").ToString());
        }

        Assert.Equal([prompt, ""], pages);
    }

    public static TheoryData<string, string> SpoiledAnswers => new()
    {
        { "issuer", "SecurityTokenInvalidIssuerException" },
        { "audience", "SecurityTokenInvalidAudienceException" },
        { "nonce", "OpenIdConnectProtocolInvalidNonceException" },
        { "key", "SecurityTokenInvalidSignatureException" },
        { "unsigned", "UnsignedTokenException" },
        { "stripped", "UnsignedTokenException" },
        { "expired", "SecurityTokenExpiredException" },
        { "iss", "AnotherProviderException" },
        { "nobody", "NoSubjectException" },
        { "another user info", "OpenIdConnectProtocolException" },
    };

    [Theory]
    [MemberData(nameof(SpoiledAnswers))]
    public async Task An_answer_that_does_not_check_signs_no_one_in(string spoiled, string logged)
    {
        // Entra's id for the person is a claim that it may leave out; the others' is one that the protocol asks for.
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), spoiled == "nobody" ? ConnectionKind.Entra : ConnectionKind.Oidc);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var right = connection.Person(user.Email!, null);
        var answer = spoiled switch
        {
            "issuer" => right with { Issuer = "https://evil.example.test" },
            "audience" => right with { Audience = "another-client" },
            "nonce" => right with { Nonce = "another-nonce" },
            "key" => right with { ForgedKey = true },
            "unsigned" => right with { Unsigned = true },
            "stripped" => right with { Stripped = true },
            "expired" => right with { ExpiredFor = TimeSpan.FromHours(1) },
            "iss" => right with { IssuerParameter = "https://evil.example.test" },
            "nobody" => right with { Claims = new() { ["email"] = user.Email!, ["sub"] = "an app's own id" } },
            "another user info" => right with { UserInfo = new() { ["sub"] = "someone else", ["email"] = user.Email!, ["email_verified"] = true } },
            _ => throw new ArgumentOutOfRangeException(nameof(spoiled)),
        };
        using var browser = factory.CreateBrowser();

        var response = await browser.UseProviderAsync(connection, answer);

        await browser.AssertNotSignedInAsync(connection, response, Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
        var failure = Assert.Single(await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed));
        Assert.Equal((AuditReasons.ProviderRefused, null), (failure.Reason, failure.SubjectId));
        Assert.True(factory.Logs.Contains($"The answer of connection {connection.Id}'s provider was refused ({logged})."), "The kind of failure wasn't logged.");
        // The same person, with the right answer.
        await browser.SignInWithProviderAsync(connection, right);
    }

    [Fact]
    public async Task An_answer_works_once_and_in_the_browser_that_asked_for_it_alone()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        using var another = factory.CreateBrowser();
        var callback = connection.Provider.SignIn(await browser.GoToProviderAsync(connection), connection.Person(user.Email!, null));

        await another.AssertNotSignedInAsync(connection, await another.GetAsync(callback), Upstream.Refused);
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf((await browser.GetAsync(callback)).Headers.Location!));
        var again = await browser.GetAsync(callback);

        Assert.Contains("problem=provider_refused", Oidc.PathOf(again.Headers.Location!));
        Assert.Equal(1, await factory.SessionCountAsync(connection.Tenant, user.Id));
    }

    [Fact]
    public async Task One_provider_s_answer_cannot_be_passed_off_as_another_s()
    {
        var tenant = await factory.CreateTenantAsync();
        var (honest, dishonest) = (await factory.ConnectAsync(tenant), await factory.ConnectAsync(tenant));
        var user = await factory.CreateUserAsync(tenant, email: honest.NewEmail());
        using var browser = factory.CreateBrowser();
        var callback = dishonest.Provider.SignIn(await browser.GoToProviderAsync(dishonest), honest.Person(user.Email!, null));

        // The dishonest provider's answer, at the honest one's address: the state isn't that connection's.
        var response = await browser.GetAsync(callback.Replace(dishonest.Id.ToString(), honest.Id.ToString(), StringComparison.Ordinal));

        await browser.AssertNotSignedInAsync(honest, response, Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(tenant, user.Id));
    }

    [Fact]
    public async Task A_person_who_gives_up_at_the_provider_is_told_so()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        using var browser = factory.CreateBrowser();
        var words = TestData.Unique("the provider's own words");

        var response = await browser.GetAsync(FakeProvider.Refuse(await browser.GoToProviderAsync(connection), "access_denied", words));

        await browser.AssertNotSignedInAsync(connection, response, "provider_denied");
        Assert.False(factory.Logs.Contains(words));
        var failure = Assert.Single(await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed));
        Assert.Equal((AuditReasons.ProviderRefused, "access_denied"), (failure.Reason, AuditService.DataOf(failure)["error"]));
    }

    [Theory]
    [InlineData("login_required", true)]
    [InlineData("something_of_their_own", false)]
    public async Task A_provider_s_error_is_kept_as_a_known_code_and_never_as_its_words(string error, bool known)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        using var browser = factory.CreateBrowser();
        var words = TestData.Unique("ada@example.test isn't allowed");

        var atTheBrowser = await browser.GetAsync(FakeProvider.Refuse(await browser.GoToProviderAsync(connection), error, words));
        await browser.AssertNotSignedInAsync(connection, atTheBrowser, Upstream.Refused);
        connection.Provider.TokenError = (error, words);
        var atTheToken = await browser.UseProviderAsync(connection, connection.Person(connection.NewEmail(), null));
        await browser.AssertNotSignedInAsync(connection, atTheToken, Upstream.Refused);

        Assert.False(factory.Logs.Contains(words));
        var failures = await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal(2, failures.Count);
        Assert.All(failures, failure => Assert.Equal(known ? error : null, AuditService.DataOf(failure).GetValueOrDefault("error")));
    }

    [Fact]
    public async Task A_provider_that_is_down_leaves_the_password()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var callback = connection.Provider.SignIn(await browser.GoToProviderAsync(connection), connection.Person(user.Email!, null));
        connection.Provider.Down = true;

        // Between the page and the answer.
        await browser.AssertNotSignedInAsync(connection, await browser.GetAsync(callback), "provider_unreachable");
        // Before the page: another server, which hasn't read what the provider publishes.
        await using var server = factory.WithWebHostBuilder(_ => { });
        using var fresh = AuthServerFactory.CreateBrowser(server);
        var page = await fresh.TypeAddressAsync(connection.Tenant, user.Email!);

        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
        var text = await page.Content.ReadAsStringAsync(Cancellation);
        Assert.Contains("can&#x27;t be reached", text);
        Assert.Contains("way=password", text);
        Assert.True(factory.Logs.Contains($"The provider of connection {connection.Id} could not be reached (HttpRequestException)."));
    }

    [Fact]
    public async Task A_provider_s_document_must_name_the_connection_s_issuer_and_https_addresses()
    {
        var tenant = await factory.CreateTenantAsync();
        var (another, plain) = (await factory.ConnectAsync(tenant), await factory.ConnectAsync(tenant));
        another.Provider.PublishedIssuer = "https://evil.example.test";
        plain.Provider.PublishedTokenEndpoint = plain.Provider.Issuer.Replace("https:", "http:", StringComparison.Ordinal) + "/token";
        using var browser = factory.CreateBrowser();

        foreach (var (connection, kind) in new[] { (another, "WrongIssuerException"), (plain, "NotHttpsException") })
        {
            var page = await browser.TypeAddressAsync(tenant, connection.NewEmail());
            Assert.Equal(HttpStatusCode.OK, page.StatusCode);
            Assert.True(factory.Logs.Contains($"The provider of connection {connection.Id} could not be reached ({kind})."), kind);
        }
    }

    [Fact]
    public async Task A_provider_s_new_key_is_read_when_it_is_first_seen()
    {
        // The library reads a provider's keys again five minutes apart at most.
        var clock = new MovedClock();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = connection.Person(user.Email!, null);
        using var browser = AuthServerFactory.CreateBrowser(server);
        await browser.SignInWithProviderAsync(connection, person);

        connection.Provider.ChangeKey();

        await TestData.EventuallyAsync(async () =>
            Oidc.PathOf((await browser.UseProviderAsync(connection, person)).Headers.Location!) == connection.Tenant.Url("Auth"));
    }

    [Fact]
    public async Task A_disabled_connection_s_answers_are_refused()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var callback = connection.Provider.SignIn(await browser.GoToProviderAsync(connection), connection.Person(user.Email!, null));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Enabled: false));

        await browser.AssertNotSignedInAsync(connection, await browser.GetAsync(callback), Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task A_provider_in_the_server_s_own_network_is_called_only_if_the_operator_allows_it(bool allowed)
    {
        // Something listens on the server's own machine, which a customer names as their provider.
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var tenant = await factory.CreateTenantAsync();
        await using var server = factory.WithWebHostBuilder(builder => builder
            .UseSetting("AuthServer:Connections:AllowPrivateNetworks", allowed ? "true" : "false")
            // The server's own handler, instead of the tests' network.
            .ConfigureTestServices(services => services.Remove(
                services.Last(service => service.IsKeyedService && Equals(service.ServiceKey, AuthServerFactory.UpstreamHandlerKey)))));
        using var browser = AuthServerFactory.CreateBrowser(server);

        foreach (var host in new[] { "127.0.0.1", "localhost", "[::ffff:127.0.0.1]" })
        {
            var domain = $"{TestData.Unique("d")}.example.test";
            await factory.CreateConnectionAsync(tenant, new ConnectionInput(
                ConnectionKind.Oidc, "Internal", "client", "secret", [domain], Issuer: $"https://{host}:{port}"));
            var asking = browser.TypeAddressAsync(tenant, $"ada@{domain}");
            if (allowed)
                (await listener.AcceptTcpClientAsync(Cancellation)).Dispose();
            Assert.Equal(HttpStatusCode.OK, (await asking).StatusCode);
        }

        Assert.False(listener.Pending());
        if (!allowed)
            Assert.True(factory.Logs.Contains("PrivateAddressException"));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Refused_answers_count_for_their_ip_address(bool gaveUp)
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        using var elsewhere = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        var right = connection.Provider.SignIn(await browser.GoToProviderAsync(connection), connection.Person(user.Email!, null));

        // Giving up at the provider counts too: anyone can write that address, and each one leaves an event.
        if (gaveUp)
            await browser.GetAsync(FakeProvider.Refuse(await browser.GoToProviderAsync(connection), "access_denied", ""));
        else
            await browser.UseProviderAsync(connection, connection.Person("someone@elsewhere.example.test", null));
        var limited = await browser.GetAsync(right);

        await browser.AssertNotSignedInAsync(connection, limited, "too_many_attempts");
        await elsewhere.SignInWithProviderAsync(connection, connection.Person(user.Email!, null));
        // Never toward the lockout of whoever has the address.
        Assert.Equal(0, (await factory.StoredUserAsync(connection.Tenant, user.Id))!.AccessFailedCount);
    }

    [Fact]
    public async Task Nothing_is_added_to_the_app_that_AuthServer_runs_in()
    {
        var connection = await factory.ConnectAsync(await factory.CreateTenantAsync());
        using var browser = factory.CreateBrowser();
        await browser.GoToProviderAsync(connection);

        var schemes = await factory.Services.GetRequiredService<IAuthenticationSchemeProvider>().GetAllSchemesAsync();

        Assert.DoesNotContain(schemes, scheme => scheme.HandlerType == typeof(OpenIdConnectHandler));
        Assert.Empty(factory.Services.GetServices<IPostConfigureOptions<OpenIdConnectOptions>>());
        Assert.Null(factory.Services.GetService<HttpMessageHandler>());
    }

    [Fact]
    public async Task Nothing_the_provider_or_the_person_wrote_reaches_the_logs_even_at_Trace()
    {
        await using var microsoft = factory.WithTraceLogging("Microsoft");
        await using var ours = factory.WithTraceLogging("AuthServer");
        foreach (var server in new[] { microsoft, ours })
        {
            var connection = await factory.ConnectAsync(await factory.CreateTenantAsync(), change: input => input with { CreateUsers = true });
            var person = connection.Person(connection.NewEmail(), TestData.Unique("subject"));
            person.Claims["name"] = TestData.Unique("Grace");
            using var browser = AuthServerFactory.CreateBrowser(server);

            var address = Upstream.ProviderIn(await browser.TypeAddressAsync(connection.Tenant, (string)person.Claims["email"]), connection);
            var callback = connection.Provider.SignIn(address, person);
            Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf((await browser.GetAsync(callback)).Headers.Location!));

            var request = QueryHelpers.ParseQuery(address.Query);
            var secrets = new Dictionary<string, string>
            {
                ["the address"] = (string)person.Claims["email"],
                ["the provider's id for them"] = (string)person.Claims["sub"],
                ["their name"] = (string)person.Claims["name"],
                ["the client secret"] = FakeProvider.ClientSecret,
                ["the nonce"] = request["nonce"].ToString(),
            };
            Assert.All(secrets, secret => Assert.False(factory.Logs.Contains(secret.Value), $"{secret.Key} reached the logs."));
        }
    }
}
