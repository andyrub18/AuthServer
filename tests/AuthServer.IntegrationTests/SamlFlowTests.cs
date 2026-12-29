using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Xml;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using AuthServer.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0034's journey: the request, the provider's post from another site, and our own redirect. An answer is taken from the browser that
/// asked for it, for its own request and connection, once. <c>SamlProtocolTests</c> has every way to spoil the document itself.
/// </summary>
public sealed class SamlFlowTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_metadata_document_names_the_two_addresses_that_the_request_has()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync(), input => input with { Enabled = false });
        using var browser = factory.CreateBrowser();

        // Before it's enabled: the provider needs it first.
        var response = await browser.GetAsync(connection.Path("metadata"));
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Enabled: true));
        var ask = await browser.GoToSamlAsync(connection);

        Assert.Equal((HttpStatusCode.OK, "application/samlmetadata+xml"), (response.StatusCode, response.Content.Headers.ContentType?.MediaType));
        var document = new XmlDocument();
        document.LoadXml(await response.Content.ReadAsStringAsync(Cancellation));
        var consumer = (XmlElement)Assert.Single(document.GetElementsByTagName("AssertionConsumerService", "urn:oasis:names:tc:SAML:2.0:metadata").Cast<XmlNode>());
        Assert.Equal((ask.EntityId, ask.AcsUrl), (document.DocumentElement!.GetAttribute("entityID"), consumer.GetAttribute("Location")));
        Assert.Equal(("https://localhost" + connection.Path("metadata"), "https://localhost" + connection.Path("acs")), (ask.EntityId, ask.AcsUrl));
    }

    [Fact]
    public async Task Only_a_saml_connection_of_the_tenant_has_these_addresses()
    {
        var saml = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var oidc = await factory.ConnectAsync(saml.Tenant);
        var elsewhere = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        foreach (var url in new[] { oidc.Tenant.Url($"connect/upstream/{oidc.Id}"), elsewhere.Url($"connect/upstream/{saml.Id}"), saml.Tenant.Url($"connect/upstream/{Guid.NewGuid()}") })
        {
            Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync($"{url}/metadata")).StatusCode);
            Assert.Equal(HttpStatusCode.NotFound, (await browser.PostFromAnotherSiteAsync(factory, $"{url}/acs", ("SAMLResponse", "x"), ("RelayState", "x"))).StatusCode);
        }

        // An answer is posted, never read from a URL.
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(saml.Path("acs"))).StatusCode);
    }

    [Fact]
    public async Task The_cookies_go_to_this_connection_alone_and_the_answer_waits_in_one_that_no_other_site_s_post_carries()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();

        var sent = await browser.PostWithTokenFromAsync(
            connection.Tenant.Url("Auth/Account/Login"), connection.Tenant.Url("Auth/Account/Login?handler=Continue"), ("Connection", connection.Id.ToString()));
        var ask = Saml.AskIn(sent, connection);
        var posted = await browser.AnswerAsync(factory, connection, ask, SamlConnection.Person(user.Email!));
        var finished = await browser.FinishAsync(connection, posted);

        var journey = Assert.Single(CookiesOf(sent), cookie => cookie.StartsWith(Saml.JourneyCookie, StringComparison.Ordinal));
        AssertAttributes(journey, "secure", "samesite=none", "httponly", "max-age=900", $"path={connection.Path("").TrimEnd('/')}");
        var answer = Assert.Single(CookiesOf(posted), cookie => cookie.StartsWith(Saml.AnswerCookie, StringComparison.Ordinal));
        AssertAttributes(answer, "secure", "samesite=lax", "httponly", "max-age=60", $"path={connection.Path("").TrimEnd('/')}");
        // Neither shows what it holds, and each goes once it's used. The post opens no session.
        Assert.DoesNotContain(user.Email!, Uri.UnescapeDataString(answer));
        Assert.Contains(CookiesOf(posted), cookie => cookie.StartsWith(Saml.JourneyCookie + ask.RequestId + "=;", StringComparison.Ordinal) && cookie.Contains("1970"));
        Assert.Contains(CookiesOf(finished), cookie => cookie.StartsWith(Saml.AnswerCookie + ask.RequestId + "=;", StringComparison.Ordinal) && cookie.Contains("1970"));
        Assert.DoesNotContain(CookiesOf(posted), cookie => cookie.StartsWith(".AuthServer.Session", StringComparison.Ordinal));
        Assert.True(posted.Headers.CacheControl?.NoStore);
        Assert.Equal((ask.RequestId, 33), (ask.RelayState, ask.RequestId.Length));
    }

    [Fact]
    public async Task An_answer_works_once()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var ask = await browser.GoToSamlAsync(connection);
        (string, string)[] form = [("SAMLResponse", connection.Provider.Answer(ask, SamlConnection.Person(user.Email!))), ("RelayState", ask.RelayState)];
        var asked = browser.Cookies.GetAllCookies().Where(IsSamls).ToList();
        var first = await browser.PostFromAnotherSiteAsync(factory, connection.Path("acs"), form);
        var answered = browser.Cookies.GetAllCookies().Where(IsSamls).ToList();
        var callback = Oidc.PathOf(first.Headers.Location!);
        Assert.Equal(connection.Tenant.Url("Auth"), Oidc.PathOf((await browser.GetAsync(callback)).Headers.Location!));

        // The browser gave its cookies back: neither the post nor the redirect works again there.
        using var later = factory.CreateBrowser();
        await later.AssertNotSignedInAsync(connection.Tenant, await later.PostFromAnotherSiteAsync(factory, connection.Path("acs"), form), Upstream.Refused);
        await later.AssertNotSignedInAsync(connection.Tenant, await later.GetAsync(callback), Upstream.Refused);
        // Nor for someone who kept a copy of the cookies, from either step.
        foreach (var (kept, repeat) in new[] { (answered, false), (asked, true) })
        {
            using var thief = factory.CreateBrowser();
            kept.ForEach(cookie => thief.Cookies.Add(new Cookie(cookie.Name, cookie.Value, cookie.Path, cookie.Domain) { Secure = true }));
            var response = repeat
                ? await thief.FinishAsync(connection, await thief.PostFromAnotherSiteAsync(factory, connection.Path("acs"), form))
                : await thief.GetAsync(callback);
            await thief.AssertNotSignedInAsync(connection.Tenant, response, Upstream.Refused);
        }

        Assert.Equal(1, await factory.SessionCountAsync(connection.Tenant, user.Id));
        foreach (var reason in new[] { "NotAsked", "NoAnswerWaiting", "AnsweredBefore" })
            Assert.True(factory.Logs.Contains($"The answer of connection {connection.Id}'s provider was refused ({reason})."), reason);
        var rows = await factory.UseAsync<AuthServerDbContext, List<AnsweredRequest>>(connection.Tenant, db => db.AnsweredRequests.AsNoTracking().ToListAsync(Cancellation));
        Assert.Equal(ask.RequestId, Assert.Single(rows).RequestId);
    }

    [Fact]
    public async Task One_answer_sent_at_once_by_several_opens_one_session()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        await browser.SignInWithSamlAsync(factory, connection, SamlConnection.Person(user.Email!, "the.name"));
        var posted = await browser.AnswerAsync(factory, connection, await browser.GoToSamlAsync(connection), SamlConnection.Person(user.Email!, "the.name"));
        var callback = Oidc.PathOf(posted.Headers.Location!);
        var copies = Enumerable.Range(0, 5).Select(_ => factory.CreateBrowser()).ToList();
        foreach (var cookie in browser.Cookies.GetAllCookies().Where(IsSamls))
            copies.ForEach(copy => copy.Cookies.Add(new Cookie(cookie.Name, cookie.Value, cookie.Path, cookie.Domain) { Secure = true }));

        var responses = await Task.WhenAll(copies.Select(copy => copy.GetAsync(callback)));

        Assert.Single(responses, response => Oidc.PathOf(response.Headers.Location!) == connection.Tenant.Url("Auth"));
        Assert.Equal(2, await factory.SessionCountAsync(connection.Tenant, user.Id));
        copies.ForEach(copy => copy.Dispose());
    }

    [Fact]
    public async Task Another_browser_s_answer_signs_no_one_in()
    {
        // Someone who posts their own answer from a page of theirs would have the visitor sign in as them.
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var theirs = factory.CreateBrowser();
        using var visitor = factory.CreateBrowser();
        var ask = await theirs.GoToSamlAsync(connection);
        var own = await visitor.GoToSamlAsync(connection);
        var answer = connection.Provider.Answer(ask, SamlConnection.Person(user.Email!));

        foreach (var state in new[] { ask.RelayState, own.RelayState })
        {
            var response = await visitor.PostFromAnotherSiteAsync(factory, connection.Path("acs"), ("SAMLResponse", answer), ("RelayState", state));
            await visitor.AssertNotSignedInAsync(connection.Tenant, response, Upstream.Refused);
        }

        // Nor the redirect alone, once the answer was checked in the browser that asked.
        var posted = await theirs.PostFromAnotherSiteAsync(factory, connection.Path("acs"), ("SAMLResponse", answer), ("RelayState", ask.RelayState));
        await visitor.AssertNotSignedInAsync(connection.Tenant, await visitor.GetAsync(Oidc.PathOf(posted.Headers.Location!)), Upstream.Refused);
        Assert.Equal(0, await factory.SessionCountAsync(connection.Tenant, user.Id));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task A_checked_answer_of_one_connection_is_nothing_to_another(bool sameTenant)
    {
        // Whoever runs a provider can have it say anything. The answer waits in their own browser, where they can move it.
        var theirs = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var ours = await factory.ConnectSamlAsync(sameTenant ? theirs.Tenant : await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(ours.Tenant, email: ours.NewEmail());
        using var first = factory.CreateBrowser();
        await first.SignInWithSamlAsync(factory, ours, SamlConnection.Person(user.Email!, "the.name"));
        using var browser = factory.CreateBrowser();
        var ask = await browser.GoToSamlAsync(theirs);
        var posted = await browser.AnswerAsync(factory, theirs, ask, SamlConnection.Person(user.Email!, "the.name"));
        using var elsewhere = factory.CreateBrowser();
        foreach (var cookie in browser.Cookies.GetAllCookies().Where(IsSamls))
            elsewhere.Cookies.Add(new Cookie(cookie.Name, cookie.Value, ours.Path("").TrimEnd('/'), cookie.Domain) { Secure = true });

        var response = await elsewhere.GetAsync(Oidc.PathOf(posted.Headers.Location!).Replace(theirs.Path(""), ours.Path(""), StringComparison.Ordinal));

        await elsewhere.AssertNotSignedInAsync(ours.Tenant, response, Upstream.Refused);
        Assert.True(factory.Logs.Contains($"The answer of connection {ours.Id}'s provider was refused (NoAnswerWaiting)."));
        Assert.Equal(1, await factory.SessionCountAsync(ours.Tenant, user.Id));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("https://app.example.test/")]
    [InlineData("_00000000000000000000000000000000")]
    public async Task A_provider_s_portal_starts_nothing_and_the_log_says_so(string? state)
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var ask = new SamlAsk("_unsolicited", "", "https://localhost" + connection.Path("metadata"), "https://localhost" + connection.Path("acs"), false, "");
        var answer = connection.Provider.Answer(ask, SamlConnection.Person(user.Email!) with { InResponseTo = "" });

        var response = await browser.PostFromAnotherSiteAsync(
            factory, connection.Path("acs"), state is null ? [("SAMLResponse", answer)] : [("SAMLResponse", answer), ("RelayState", state)]);

        await browser.AssertNotSignedInAsync(connection.Tenant, response, Upstream.Refused);
        Assert.True(factory.Logs.Contains($"The answer of connection {connection.Id}'s provider was refused (NotAsked)."));
    }

    [Fact]
    public async Task An_answer_that_is_not_right_is_refused_and_recorded_without_its_words()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var right = SamlConnection.Person(user.Email!);
        using var browser = factory.CreateBrowser();
        SamlAnswer[] wrong =
        [
            right with { ForgedKey = true }, right with { Signed = SamlSigned.Nothing }, right with { Audience = "https://another.example.test" },
            right with { InResponseTo = "_another" }, right with { Recipient = "https://another.example.test/acs" }, right with { NotOnOrAfter = -10 },
            right with { Tamper = xml => xml.Replace(user.Email!, "boss@" + connection.Domain, StringComparison.Ordinal) },
        ];

        foreach (var answer in wrong)
            await browser.AssertNotSignedInAsync(connection.Tenant, await browser.UseSamlAsync(factory, connection, answer), Upstream.Refused);

        var failures = await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed);
        Assert.Equal(wrong.Length, failures.Count);
        Assert.All(failures, failure =>
        {
            Assert.Equal((AuditReasons.ProviderRefused, AuditActorTypes.Anonymous), (failure.Reason, failure.ActorType));
            Assert.Equal([KeyValuePair.Create("connection_id", connection.Id.ToString())], AuditService.DataOf(failure));
        });
        Assert.Equal(0, await factory.SessionCountAsync(connection.Tenant, user.Id));
        Assert.False(factory.Logs.Contains(user.Email!));
    }

    [Theory]
    [InlineData("AuthnFailed", "provider_denied")]
    [InlineData("RequestDenied", "provider_denied")]
    [InlineData("NoPassive", Upstream.Refused)]
    public async Task A_provider_that_gives_a_status_instead_of_an_answer_is_told_apart(string status, string problem)
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        using var browser = factory.CreateBrowser();

        var response = await browser.UseSamlAsync(
            factory, connection, new SamlAnswer("none") { NoAssertion = true, Status = "Responder", InnerStatus = status, Signed = SamlSigned.Response });

        await browser.AssertNotSignedInAsync(connection.Tenant, response, problem);
        var failure = Assert.Single(await factory.AuditEventsAsync(connection.Tenant, e => e.Action == AuditActions.UserSignInFailed));
        Assert.Equal((AuditReasons.ProviderRefused, status), (failure.Reason, AuditService.DataOf(failure)["error"]));
    }

    [Fact]
    public async Task A_body_that_is_no_form_of_a_reasonable_size_is_not_read()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        async Task RefusedAsync(HttpContent content)
        {
            using (content)
                await browser.AssertNotSignedInAsync(
                    connection.Tenant, await browser.PostFromAnotherSiteAsync(factory, connection.Path("acs"), content), Upstream.Refused);
        }

        // Each would be right but for its size or its type.
        async Task<(SamlAsk Ask, string Answer)> RightAsync()
        {
            var ask = await browser.GoToSamlAsync(connection);
            return (ask, connection.Provider.Answer(ask, SamlConnection.Person(user.Email!)));
        }

        var (first, large) = await RightAsync();
        var form = $"RelayState={first.RelayState}&SAMLResponse={Uri.EscapeDataString(large)}&more={new string('a', 200 * 1024)}&again={new string('a', 200 * 1024)}";
        await RefusedAsync(new StringContent(form, Encoding.ASCII, "application/x-www-form-urlencoded"));
        // Without saying how long it is.
        await RefusedAsync(new UnsizedForm(form));
        var (second, multipart) = await RightAsync();
        await RefusedAsync(new MultipartFormDataContent { { new StringContent(multipart), "SAMLResponse" }, { new StringContent(second.RelayState), "RelayState" } });
        var (third, twice) = await RightAsync();
        await RefusedAsync(new StringContent(
            $"RelayState={third.RelayState}&SAMLResponse={Uri.EscapeDataString(twice)}&SAMLResponse=another", Encoding.ASCII, "application/x-www-form-urlencoded"));
        await RefusedAsync(new StringContent("", Encoding.ASCII, "text/plain"));

        Assert.True(factory.Logs.Contains($"The answer of connection {connection.Id}'s provider was refused (NotAnAnswer)."));
    }

    [Fact]
    public async Task A_disabled_connection_s_answers_are_refused_at_both_steps()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var ask = await browser.GoToSamlAsync(connection);
        var checkedBefore = await browser.AnswerAsync(factory, connection, await browser.GoToSamlAsync(connection), SamlConnection.Person(user.Email!));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Enabled: false));

        await browser.AssertNotSignedInAsync(connection.Tenant, await browser.FinishAsync(connection, checkedBefore), Upstream.Refused);
        await browser.AssertNotSignedInAsync(
            connection.Tenant, await browser.AnswerAsync(factory, connection, ask, SamlConnection.Person(user.Email!)), Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
    }

    [Fact]
    public async Task A_domain_removed_while_the_answer_waits_links_no_one()
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = factory.CreateBrowser();
        var posted = await browser.AnswerAsync(factory, connection, await browser.GoToSamlAsync(connection), SamlConnection.Person(user.Email!));

        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Domains: [$"another.{connection.Domain}"]));

        await browser.AssertNotSignedInAsync(connection.Tenant, await browser.FinishAsync(connection, posted), Upstream.Refused);
        Assert.Empty(await factory.ExternalLoginsOfAsync(connection.Tenant, user.Id));
    }

    [Fact]
    public async Task The_cookies_stop_working_after_a_while_and_answered_requests_are_forgotten_later()
    {
        var clock = new MovedClock();
        await using var server = factory.WithWebHostBuilder(builder => builder.ConfigureTestServices(services => services.AddSingleton<TimeProvider>(clock)));
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = SamlConnection.Person(user.Email!) with { NotOnOrAfter = 300, ConfirmationEnds = 300, NotBefore = -300 };
        using var browser = AuthServerFactory.CreateBrowser(server);
        Task<List<string>> AnsweredAsync() => factory.UseAsync<AuthServerDbContext, List<string>>(
            connection.Tenant, db => db.AnsweredRequests.Select(request => request.RequestId).ToListAsync(Cancellation));

        // The person took too long at the provider.
        var late = await browser.GoToSamlAsync(connection);
        clock.Ahead += TimeSpan.FromMinutes(16);
        await browser.AssertNotSignedInAsync(connection.Tenant, await browser.AnswerAsync(server, connection, late, person), Upstream.Refused);
        // The redirect came too late.
        var posted = await browser.AnswerAsync(server, connection, await browser.GoToSamlAsync(connection), person);
        clock.Ahead += TimeSpan.FromSeconds(70);
        await browser.AssertNotSignedInAsync(connection.Tenant, await browser.FinishAsync(connection, posted), Upstream.Refused);

        var first = await browser.GoToSamlAsync(connection);
        await browser.FinishAsync(connection, await browser.AnswerAsync(server, connection, first, person));
        Assert.Equal([first.RequestId], await AnsweredAsync());
        // Long after its cookies could name it.
        clock.Ahead += TimeSpan.FromMinutes(61);
        var second = await browser.GoToSamlAsync(connection);
        await browser.FinishAsync(connection, await browser.AnswerAsync(server, connection, second, person));
        Assert.Equal([second.RequestId], await AnsweredAsync());
    }

    // Giving up at the provider counts too: anyone can write that answer, and each one leaves an event.
    public static TheoryData<SamlAnswer> AnswersThatCount =>
    [
        new SamlAnswer("someone") { ForgedKey = true },
        new SamlAnswer("none") { NoAssertion = true, Status = "Responder", InnerStatus = "AuthnFailed", Signed = SamlSigned.Nothing },
    ];

    [Theory]
    [MemberData(nameof(AnswersThatCount), DisableDiscoveryEnumeration = true)]
    public async Task Refused_answers_count_for_their_ip_address(SamlAnswer wrong)
    {
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync());
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        using var browser = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        using var elsewhere = AuthServerFactory.CreateBrowser(factory.OneFailure, AuthServerFactory.NewAddress());
        var ask = await browser.GoToSamlAsync(connection);

        await browser.UseSamlAsync(factory.OneFailure, connection, wrong);
        var limited = await browser.AnswerAsync(factory.OneFailure, connection, ask, SamlConnection.Person(user.Email!));

        await browser.AssertNotSignedInAsync(connection.Tenant, limited, "too_many_attempts");
        await elsewhere.SignInWithSamlAsync(factory.OneFailure, connection, SamlConnection.Person(user.Email!));
        Assert.Equal(0, (await factory.StoredUserAsync(connection.Tenant, user.Id))!.AccessFailedCount);
    }

    [Fact]
    public async Task A_provider_s_next_certificate_works_beside_the_one_it_replaces()
    {
        var provider = new FakeSamlProvider($"urn:{TestData.Unique("idp")}");
        var (old, next) = (provider.Certificate, FakeSamlProvider.NewCertificate());
        var connection = await factory.ConnectSamlAsync(await factory.CreateTenantAsync(), provider: provider);
        var user = await factory.CreateUserAsync(connection.Tenant, email: connection.NewEmail());
        var person = SamlConnection.Person(user.Email!);
        using var browser = factory.CreateBrowser();
        async Task<string> SignInAsync(System.Security.Cryptography.X509Certificates.X509Certificate2 with)
        {
            provider.Certificate = with;
            return Oidc.PathOf((await browser.UseSamlAsync(factory, connection, person)).Headers.Location!);
        }

        var home = connection.Tenant.Url("Auth");
        Assert.Equal(home, await SignInAsync(old));
        Assert.NotEqual(home, await SignInAsync(next));
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Certificates: [old.ExportCertificatePem(), next.ExportCertificatePem()]));
        Assert.Equal((home, home), (await SignInAsync(old), await SignInAsync(next)));
        await factory.ChangeConnectionAsync(connection, new ConnectionChanges(Certificates: [next.ExportCertificatePem()]));
        Assert.Equal(home, await SignInAsync(next));
        Assert.NotEqual(home, await SignInAsync(old));
    }

    private static bool IsSamls(Cookie cookie) => cookie.Name.StartsWith(".AuthServer.Saml", StringComparison.Ordinal);

    private static List<string> CookiesOf(HttpResponseMessage response) =>
        response.Headers.TryGetValues("Set-Cookie", out var cookies) ? [.. cookies] : [];

    private static void AssertAttributes(string cookie, params string[] attributes)
    {
        var written = cookie.Split(';', StringSplitOptions.TrimEntries).Skip(1).ToList();
        Assert.All(attributes, attribute => Assert.Contains(attribute, written, StringComparer.OrdinalIgnoreCase));
        Assert.Equal(attributes.Length, written.Count);
    }

    private sealed class UnsizedForm : HttpContent
    {
        private readonly byte[] _form;

        public UnsizedForm(string form)
        {
            _form = Encoding.ASCII.GetBytes(form);
            Headers.ContentType = new MediaTypeHeaderValue("application/x-www-form-urlencoded");
        }

        protected override Task SerializeToStreamAsync(Stream stream, TransportContext? context) => stream.WriteAsync(_form).AsTask();

        protected override bool TryComputeLength(out long length)
        {
            length = 0;
            return false;
        }
    }
}
