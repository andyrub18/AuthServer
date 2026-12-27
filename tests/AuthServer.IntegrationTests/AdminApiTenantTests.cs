using System.Net;
using System.Text;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

/// <summary>
/// The tenant's own settings through the admin API (ADR-0016): languages, branding and email templates, under
/// <c>admin.tenant.manage</c>, which only the console or a seed file grants.
/// </summary>
public sealed class AdminApiTenantTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task The_settings_are_read_and_changed_as_a_merge_patch_and_recorded_by_field()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();

        var initial = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant"));
        var patched = await SendAsync(browser, tenant, token, HttpMethod.Patch, "tenant",
            new { languages = new[] { "fr", "en" }, defaultLanguage = "fr", accentColor = "#8A1C7C", emailSenderName = "Acme", passwordMinLength = 12 });
        var changed = await AdminApi.ReadJsonAsync(patched);
        var cleared = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Patch, "tenant", Json("{\"accentColor\":null}")));

        Assert.Equal(["en"], Strings(initial.GetProperty("languages")));
        Assert.Equal("en", initial.GetProperty("defaultLanguage").GetString());
        Assert.Equal(JsonValueKind.Null, initial.GetProperty("accentColor").ValueKind);
        Assert.Equal(JsonValueKind.Null, initial.GetProperty("emailSenderName").ValueKind);
        Assert.False(initial.GetProperty("hasLogo").GetBoolean());
        Assert.Equal(15, initial.GetProperty("passwordMinLength").GetInt32());
        Assert.Equal(HttpStatusCode.OK, patched.StatusCode);
        Assert.True(patched.Headers.CacheControl?.NoStore);
        Assert.Equal(["en", "fr"], Strings(changed.GetProperty("languages")));
        Assert.Equal("fr", changed.GetProperty("defaultLanguage").GetString());
        Assert.Equal("#8a1c7c", changed.GetProperty("accentColor").GetString());
        Assert.Equal("Acme", changed.GetProperty("emailSenderName").GetString());
        Assert.Equal(12, changed.GetProperty("passwordMinLength").GetInt32());
        Assert.Equal(12, cleared.GetProperty("passwordMinLength").GetInt32());
        Assert.Equal(JsonValueKind.Null, cleared.GetProperty("accentColor").ValueKind);
        Assert.Equal("Acme", cleared.GetProperty("emailSenderName").GetString());
        Assert.Equal(["en", "fr"], Strings(cleared.GetProperty("languages")));

        var events = await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged);
        Assert.Equal(
            ["accent_color", "languages default_language accent_color email_sender_name password_min_length"],
            events.Select(e => AuditService.DataOf(e)["fields"]).Order());
        Assert.All(events, e => Assert.Equal((AuditSubjectTypes.Tenant, tenant.Id.ToString()), (e.SubjectType, e.SubjectId)));
    }

    [Fact]
    public async Task The_lifetimes_are_set_one_by_one_in_seconds_and_null_goes_back_to_the_server_s()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        string[] members = ["sessionIdleSeconds", "sessionMaxSeconds", "accessTokenSeconds", "refreshTokenIdleSeconds", "refreshTokenMaxSeconds"];

        var initial = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant"));
        var changed = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Patch, "tenant", new
        {
            sessionIdleSeconds = 1800,
            sessionMaxSeconds = 36000,
            accessTokenSeconds = 300,
            refreshTokenIdleSeconds = 86400,
            refreshTokenMaxSeconds = 2592000,
        }));
        var one = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Patch, "tenant", Json("{\"sessionIdleSeconds\":null}")));

        Assert.All(members, member => Assert.Equal(JsonValueKind.Null, initial.GetProperty(member).ValueKind));
        Assert.Equal([1800, 36000, 300, 86400, 2592000], members.Select(member => changed.GetProperty(member).GetInt32()));
        Assert.Equal(JsonValueKind.Null, one.GetProperty("sessionIdleSeconds").ValueKind);
        Assert.Equal([36000, 300, 86400, 2592000], members.Skip(1).Select(member => one.GetProperty(member).GetInt32()));

        var events = await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged);
        Assert.Equal(
            ["session_idle", "session_idle session_max access_token refresh_token_idle refresh_token_max"],
            events.Select(e => AuditService.DataOf(e)["fields"]).Order());
        Assert.Equal(["1800", "default"], events.Select(e => AuditService.DataOf(e)["session_idle"]).Order());
    }

    [Fact]
    public async Task A_session_s_expiry_follows_the_tenant_s_limits_of_now()
    {
        var tenant = await factory.CreateTenantAsync();
        var service = await factory.CreateServiceClientAsync(tenant, AdminScopes.UsersRead, AdminScopes.TenantManage);
        var user = await factory.CreateUserAsync(tenant);
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        var token = await Oidc.ClientCredentialsAsync(browser.Http, service, $"{AdminScopes.UsersRead} {AdminScopes.TenantManage}");

        var before = await LeftAsync("lastSeenAt");
        await SendAsync(browser, tenant, token, HttpMethod.Patch, "tenant", new { sessionIdleSeconds = 3600, sessionMaxSeconds = 3600 });

        Assert.Equal(TimeSpan.FromHours(8), before);
        Assert.Equal(TimeSpan.FromHours(1), await LeftAsync("createdAt"));

        async Task<TimeSpan> LeftAsync(string since)
        {
            var sessions = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, $"users/{user.Id}/sessions"));
            var session = Assert.Single(sessions.GetProperty("items").EnumerateArray());
            return session.GetProperty("expiresAt").GetDateTimeOffset() - session.GetProperty(since).GetDateTimeOffset();
        }
    }

    [Theory]
    [InlineData("{\"accentColor\":\"red\"}")]
    [InlineData("{\"accentColor\":\"#123456;}body{display:none\"}")]
    [InlineData("{\"languages\":[\"es\"]}")]
    [InlineData("{\"languages\":[]}")]
    [InlineData("{\"languages\":null}")]
    [InlineData("{\"defaultLanguage\":\"ht\"}")]
    [InlineData("{\"defaultLanguage\":null}")]
    [InlineData("{\"passwordMinLength\":7}")]
    [InlineData("{\"passwordMinLength\":65}")]
    [InlineData("{\"passwordMinLength\":null}")]
    [InlineData("{\"passwordMinLength\":15.5}")]
    [InlineData("{\"sessionIdleSeconds\":0}")]
    [InlineData("{\"sessionIdleSeconds\":330}")]
    [InlineData("{\"sessionMaxSeconds\":2592060}")]
    [InlineData("{\"sessionMaxSeconds\":3600}")]
    [InlineData("{\"accessTokenSeconds\":-3600}")]
    [InlineData("{\"accessTokenSeconds\":86460}")]
    [InlineData("{\"refreshTokenIdleSeconds\":99999999999999}")]
    [InlineData("{\"refreshTokenMaxSeconds\":2147483647}")]
    [InlineData("{\"emailSenderName\":\"Acme\\r\\nBcc: someone@example.test\"}")]
    [InlineData("{\"emailSenderName\":\"0123456789012345678901234567890123456789012345678901234567890123456789\"}")]
    public async Task A_refused_setting_answers_validation_failed_and_changes_nothing(string patch)
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, tenant, token, HttpMethod.Patch, "tenant", Json(patch));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        var settings = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant"));
        Assert.Equal(["en"], Strings(settings.GetProperty("languages")));
        Assert.Equal(JsonValueKind.Null, settings.GetProperty("accentColor").ValueKind);
        Assert.Equal(JsonValueKind.Null, settings.GetProperty("emailSenderName").ValueKind);
        Assert.Empty(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged));
    }

    [Fact]
    public async Task A_logo_is_set_and_removed()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        var logo = TestData.Png(Core.Tenancy.Branding.MaxLogoBytes);

        var set = await SendAsync(browser, tenant, token, HttpMethod.Put, "tenant/logo", AdminApi.Image(logo, "image/png"));
        var withLogo = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant"));
        var served = await (await browser.GetAsync(tenant.Url("Auth/Branding/Logo"))).Content.ReadAsByteArrayAsync(Cancellation);
        var removed = await SendAsync(browser, tenant, token, HttpMethod.Delete, "tenant/logo");
        var withoutLogo = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant"));

        Assert.Equal(HttpStatusCode.NoContent, set.StatusCode);
        Assert.True(withLogo.GetProperty("hasLogo").GetBoolean());
        Assert.Equal(logo, served);
        Assert.Equal(HttpStatusCode.NoContent, removed.StatusCode);
        Assert.False(withoutLogo.GetProperty("hasLogo").GetBoolean());
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(tenant.Url("Auth/Branding/Logo"))).StatusCode);
        Assert.Equal(["logo", "logo"],
            (await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged)).Select(e => AuditService.DataOf(e)["fields"]));
    }

    public static TheoryData<string, string, byte[]> RefusedLogos => new()
    {
        { "SVG, which can carry scripts", "image/svg+xml", "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"u8.ToArray() },
        { "a JPEG sent as a PNG", "image/png", [0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, 0x4A, 0x46, 0x49, 0x46] },
        { "HTML sent as a PNG", "image/png", "<html><script>alert(1)</script></html>"u8.ToArray() },
        { "a PNG sent as HTML", "text/html", TestData.Png() },
        { "a PNG past the limit", "image/png", TestData.Png(Core.Tenancy.Branding.MaxLogoBytes + 1) },
        { "nothing", "image/png", [] },
    };

    [Theory]
    [MemberData(nameof(RefusedLogos))]
    public async Task A_logo_is_refused_unless_a_png_jpeg_or_webp_of_its_type_within_the_limit(string what, string type, byte[] content)
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, tenant, token, HttpMethod.Put, "tenant/logo", AdminApi.Image(content, type));

        Assert.True(response.StatusCode == HttpStatusCode.BadRequest, what);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        Assert.Equal(HttpStatusCode.NotFound, (await browser.GetAsync(tenant.Url("Auth/Branding/Logo"))).StatusCode);
    }

    [Fact]
    public async Task A_tenant_s_template_replaces_the_default_until_it_is_reset()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        const string path = "tenant/email-templates/invitation/fr";

        var before = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, path));
        var saved = await SendAsync(browser, tenant, token, HttpMethod.Put, path,
            new { subject = "  Bienvenue chez {{tenant}}  ", body = "Bonjour,\r\n\r\n{{link}}\r\n" });
        var custom = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, path));
        var listed = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant/email-templates"));
        var reset = await SendAsync(browser, tenant, token, HttpMethod.Delete, path);
        var after = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, path));
        var emptied = await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, "tenant/email-templates"));

        Assert.False(before.GetProperty("custom").GetBoolean());
        Assert.Equal("Configurez votre compte", before.GetProperty("subject").GetString());
        Assert.Equal(HttpStatusCode.OK, saved.StatusCode);
        Assert.True(custom.GetProperty("custom").GetBoolean());
        Assert.Equal("Bienvenue chez {{tenant}}", custom.GetProperty("subject").GetString());
        Assert.Equal("Bonjour,\n\n{{link}}", custom.GetProperty("body").GetString());
        var item = Assert.Single(listed.GetProperty("items").EnumerateArray());
        Assert.Equal(("invitation", "fr"), (item.GetProperty("message").GetString(), item.GetProperty("language").GetString()));
        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        Assert.False(after.GetProperty("custom").GetBoolean());
        Assert.Equal(before.GetProperty("body").GetString(), after.GetProperty("body").GetString());
        Assert.Empty(emptied.GetProperty("items").EnumerateArray());

        var events = (await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantEmailTemplateChanged))
            .Select(AuditService.DataOf).ToList();
        Assert.Equal(["reset", "saved"], events.Select(data => data["action"]).Order());
        Assert.All(events, data => Assert.Equal(("invitation", "fr"), (data["message"], data["language"])));
    }

    [Fact]
    public async Task Resetting_a_template_the_tenant_never_wrote_records_nothing()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();

        var reset = await SendAsync(browser, tenant, token, HttpMethod.Delete, "tenant/email-templates/password_reset/en");

        Assert.Equal(HttpStatusCode.NoContent, reset.StatusCode);
        Assert.Empty(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantEmailTemplateChanged));
    }

    [Theory]
    [InlineData("welcome/en")]
    [InlineData("invitation/es")]
    [InlineData("invitation/EN")]
    [InlineData("invitation/en-US")]
    public async Task An_unknown_message_or_language_answers_not_found(string template)
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();
        var path = $"tenant/email-templates/{template}";

        var read = await SendAsync(browser, tenant, token, HttpMethod.Get, path);
        var saved = await SendAsync(browser, tenant, token, HttpMethod.Put, path, new { subject = "Hello", body = "{{link}}" });
        var reset = await SendAsync(browser, tenant, token, HttpMethod.Delete, path);

        Assert.Equal("email_template.not_found", await AdminApi.ProblemCodeAsync(read));
        Assert.Equal("email_template.not_found", await AdminApi.ProblemCodeAsync(saved));
        Assert.Equal("email_template.not_found", await AdminApi.ProblemCodeAsync(reset));
        Assert.All([read, saved, reset], response => Assert.Equal(HttpStatusCode.NotFound, response.StatusCode));
    }

    [Theory]
    [InlineData("invitation", "Hello", "No link here.")]
    [InlineData("invitation", "Hello", "{{link}} and {{link}}")]
    [InlineData("invitation", "Hello", "{{link}} {{password}}")]
    [InlineData("invitation", "Hello {{link}}", "{{link}}")]
    [InlineData("invitation", "Hello\nBcc: someone@example.test", "{{link}}")]
    [InlineData("invitation", "", "{{link}}")]
    [InlineData("email_changed", "Changed", "{{link}}")]
    [InlineData("email_changed", "Changed", "{{expires}}")]
    [InlineData("invitation", "Hello", "{{changed_at}} {{link}}")]
    [InlineData("invitation", "Hello", "{{link}}\0")]
    public async Task A_refused_template_answers_validation_failed_and_saves_nothing(string message, string subject, string body)
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, tenant, token, HttpMethod.Put, $"tenant/email-templates/{message}/en", new { subject, body });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(response));
        Assert.False((await AdminApi.ReadJsonAsync(await SendAsync(browser, tenant, token, HttpMethod.Get, $"tenant/email-templates/{message}/en")))
            .GetProperty("custom").GetBoolean());
    }

    [Fact]
    public async Task A_template_past_its_limits_is_refused()
    {
        var (tenant, token) = await TenantAsync();
        using var browser = factory.CreateBrowser();

        var subject = await SendAsync(browser, tenant, token, HttpMethod.Put, "tenant/email-templates/invitation/en",
            new { subject = new string('s', 201), body = "{{link}}" });
        var body = await SendAsync(browser, tenant, token, HttpMethod.Put, "tenant/email-templates/invitation/en",
            new { subject = "Hello", body = "{{link}}" + new string('b', 4993) });
        var fits = await SendAsync(browser, tenant, token, HttpMethod.Put, "tenant/email-templates/invitation/en",
            new { subject = new string('s', 200), body = "{{link}}" + new string('b', 4992) });

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(subject));
        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(body));
        Assert.Equal(HttpStatusCode.OK, fits.StatusCode);
    }

    [Fact]
    public async Task The_tenant_s_endpoints_need_admin_tenant_manage()
    {
        var tenant = await factory.CreateTenantAsync();
        var others = await TokenAsync(tenant, AdminScopes.UsersManage, AdminScopes.ClientsManage, AdminScopes.AuditRead);
        using var browser = factory.CreateBrowser();
        // Each call's body is made anew: a request's content is sent once.
        (HttpMethod Method, string Path, Func<object?> Body)[] calls =
        [
            (HttpMethod.Get, "tenant", () => null),
            (HttpMethod.Patch, "tenant", () => new { accentColor = "#000000" }),
            (HttpMethod.Put, "tenant/logo", () => AdminApi.Image(TestData.Png(), "image/png")),
            (HttpMethod.Delete, "tenant/logo", () => null),
            (HttpMethod.Get, "tenant/email-templates", () => null),
            (HttpMethod.Get, "tenant/email-templates/invitation/en", () => null),
            (HttpMethod.Put, "tenant/email-templates/invitation/en", () => new { subject = "Hello", body = "{{link}}" }),
            (HttpMethod.Delete, "tenant/email-templates/invitation/en", () => null),
        ];

        foreach (var (method, path, body) in calls)
        {
            Assert.Equal(HttpStatusCode.Forbidden, (await SendAsync(browser, tenant, others, method, path, body())).StatusCode);
            Assert.Equal(HttpStatusCode.Unauthorized, (await AdminApi.SendAsync(browser.Http, tenant, null, method, path, body())).StatusCode);
        }

        Assert.Empty(await factory.AuditEventsAsync(tenant, e => e.Action == AuditActions.TenantSettingsChanged || e.Action == AuditActions.TenantEmailTemplateChanged));
    }

    [Fact]
    public async Task Another_tenant_s_token_is_refused()
    {
        var (_, token) = await TenantAsync();
        var other = await factory.CreateTenantAsync();
        using var browser = factory.CreateBrowser();

        var response = await SendAsync(browser, other, token, HttpMethod.Patch, "tenant", new { accentColor = "#000000" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Empty(await factory.AuditEventsAsync(other, e => e.Action == AuditActions.TenantSettingsChanged));
    }

    [Fact]
    public async Task The_admin_api_never_grants_admin_tenant_manage()
    {
        var tenant = await factory.CreateTenantAsync();
        var token = await TokenAsync(tenant, AdminScopes.ClientsManage);
        using var browser = factory.CreateBrowser();

        var created = await SendAsync(browser, tenant, token, HttpMethod.Post, "clients",
            new { clientId = TestData.Unique("service"), displayName = "Service", type = "service", scopes = new[] { AdminScopes.TenantManage } });

        Assert.Equal("validation_failed", await AdminApi.ProblemCodeAsync(created));
    }

    // A tenant of its own, since a test changes its settings, and a token for its tenant settings.
    private async Task<(TestTenant Tenant, string Token)> TenantAsync()
    {
        var tenant = await factory.CreateTenantAsync();
        return (tenant, await TokenAsync(tenant, AdminScopes.TenantManage));
    }

    private async Task<string> TokenAsync(TestTenant tenant, params string[] scopes)
    {
        var service = await factory.CreateServiceClientAsync(tenant, scopes);
        using var browser = factory.CreateBrowser();
        return await Oidc.ClientCredentialsAsync(browser.Http, service, string.Join(' ', scopes));
    }

    private static Task<HttpResponseMessage> SendAsync(TestBrowser browser, TestTenant tenant, string token, HttpMethod method, string path, object? body = null) =>
        AdminApi.SendAsync(browser.Http, tenant, token, method, path, body);

    private static StringContent Json(string json) => new(json, Encoding.UTF8, "application/json");

    private static IEnumerable<string?> Strings(JsonElement array) => array.EnumerateArray().Select(value => value.GetString());
}
