using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using AuthServer.ContractTests.Hosting;

namespace AuthServer.ContractTests;

/// <summary>
/// The tenant's own settings (ADR-0016), as a product's back end changes them: languages, accent color, sender name, logo and email
/// templates, whether users need a second factor (ADR-0021), and how long sessions and tokens last (ADR-0029), under
/// <c>admin.tenant.manage</c>. The suite's tenant is shared: each test puts back what it changed, and the tests of this class run one
/// after another.
/// </summary>
public sealed class TenantSettingsContractTests(ContractServer server)
{
    private readonly Consumer _consumer = new(server);

    [Fact]
    public async Task The_settings_read_with_their_types()
    {
        var settings = await SettingsAsync();

        var languages = Consumer.Strings(settings, "languages");
        Assert.NotEmpty(languages);
        Assert.Contains(settings.GetProperty("defaultLanguage").GetString(), languages);
        Assert.Contains(settings.GetProperty("accentColor").ValueKind, new[] { JsonValueKind.String, JsonValueKind.Null });
        Assert.Contains(settings.GetProperty("emailSenderName").ValueKind, new[] { JsonValueKind.String, JsonValueKind.Null });
        Assert.Contains(settings.GetProperty("hasLogo").ValueKind, new[] { JsonValueKind.True, JsonValueKind.False });
        Assert.Contains(settings.GetProperty("mfa").GetString(), new[] { "optional", "required" });
        Assert.InRange(settings.GetProperty("passwordMinLength").GetInt32(), 8, 64);
        foreach (var lifetime in new[] { "sessionIdleSeconds", "sessionMaxSeconds", "accessTokenSeconds", "refreshTokenIdleSeconds", "refreshTokenMaxSeconds" })
            Assert.Contains(settings.GetProperty(lifetime).ValueKind, new[] { JsonValueKind.Number, JsonValueKind.Null });
    }

    [Fact]
    public async Task An_access_token_lasts_as_long_as_the_tenant_says_and_null_goes_back_to_the_server_s()
    {
        // The one lifetime that ends nothing of the tests running alongside: their tokens still last longer than they do.
        var before = (await SettingsAsync()).GetProperty("accessTokenSeconds");
        try
        {
            using var changed = await PatchAsync("{\"accessTokenSeconds\":1200}");
            var seconds = (await Consumer.JsonAsync(changed, HttpStatusCode.OK)).GetProperty("accessTokenSeconds").GetInt32();
            var expiresIn = await ExpiresInAsync();
            using var cleared = await PatchAsync("{\"accessTokenSeconds\":null}");
            var afterClearing = await Consumer.JsonAsync(cleared, HttpStatusCode.OK);

            Assert.Equal(1200, seconds);
            Assert.InRange(expiresIn, 1190, 1200);
            Assert.Equal(JsonValueKind.Null, afterClearing.GetProperty("accessTokenSeconds").ValueKind);
        }
        finally
        {
            using var restored = await PatchAsync($"{{\"accessTokenSeconds\":{before.GetRawText()}}}");
            await Consumer.JsonAsync(restored, HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task The_shortest_password_changes_by_merge_patch()
    {
        var before = (await SettingsAsync()).GetProperty("passwordMinLength").GetInt32();
        var another = before == 64 ? 63 : before + 1;
        try
        {
            using var changed = await PatchAsync(JsonSerializer.Serialize(new { passwordMinLength = another }));

            Assert.Equal(another, (await Consumer.JsonAsync(changed, HttpStatusCode.OK)).GetProperty("passwordMinLength").GetInt32());
        }
        finally
        {
            using var restored = await PatchAsync(JsonSerializer.Serialize(new { passwordMinLength = before }));
            await Consumer.JsonAsync(restored, HttpStatusCode.OK);
        }
    }

    [Fact]
    public async Task The_second_factor_requirement_is_set_by_merge_patch()
    {
        // Set to what it is: switching the shared tenant to required would end the sessions of tests running alongside (ADR-0021).
        var mfa = (await SettingsAsync()).GetProperty("mfa").GetString();

        using var response = await PatchAsync(JsonSerializer.Serialize(new { mfa }));

        Assert.Equal(mfa, (await Consumer.JsonAsync(response, HttpStatusCode.OK)).GetProperty("mfa").GetString());
    }

    [Fact]
    public async Task The_accent_color_and_sender_name_change_by_merge_patch_and_clear_with_null()
    {
        var before = await SettingsAsync();
        try
        {
            using var changed = await PatchAsync("{\"accentColor\":\"#123ABC\",\"emailSenderName\":\"Contract suite\"}");
            var after = await Consumer.JsonAsync(changed, HttpStatusCode.OK);
            using var cleared = await PatchAsync("{\"accentColor\":null}");
            var afterClearing = await Consumer.JsonAsync(cleared, HttpStatusCode.OK);

            Assert.Equal("#123abc", after.GetProperty("accentColor").GetString());
            Assert.Equal("Contract suite", after.GetProperty("emailSenderName").GetString());
            Assert.Equal(Consumer.Strings(before, "languages"), Consumer.Strings(after, "languages"));
            Assert.Equal(JsonValueKind.Null, afterClearing.GetProperty("accentColor").ValueKind);
            Assert.Equal("Contract suite", afterClearing.GetProperty("emailSenderName").GetString());
        }
        finally
        {
            using var restored = await PatchAsync(JsonSerializer.Serialize(new
            {
                accentColor = before.GetProperty("accentColor").GetString(),
                emailSenderName = before.GetProperty("emailSenderName").GetString(),
            }));
            await Consumer.JsonAsync(restored, HttpStatusCode.OK);
        }
    }

    [Theory]
    [InlineData("{\"accentColor\":\"red\"}")]
    [InlineData("{\"accentColor\":\"#123456;}\"}")]
    [InlineData("{\"languages\":[\"xx\"]}")]
    [InlineData("{\"languages\":[]}")]
    [InlineData("{\"emailSenderName\":\"Contract\\nBcc: someone@example.test\"}")]
    [InlineData("{\"mfa\":null}")]
    [InlineData("{\"mfa\":\"sometimes\"}")]
    [InlineData("{\"passwordMinLength\":7}")]
    [InlineData("{\"passwordMinLength\":65}")]
    [InlineData("{\"passwordMinLength\":null}")]
    [InlineData("{\"sessionIdleSeconds\":60}")]
    [InlineData("{\"sessionMaxSeconds\":2592060}")]
    [InlineData("{\"accessTokenSeconds\":90000}")]
    [InlineData("{\"refreshTokenIdleSeconds\":3601}")]
    [InlineData("{\"refreshTokenMaxSeconds\":0}")]
    public async Task A_refused_setting_answers_400_validation_failed(string patch)
    {
        using var response = await PatchAsync(patch);

        await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task A_logo_is_set_served_to_anyone_and_removed()
    {
        var before = await SettingsAsync();
        (byte[] Content, string Type)? previous = before.GetProperty("hasLogo").GetBoolean() ? await LogoAsync() : null;
        var logo = Png();
        try
        {
            using var set = await _consumer.AdminAsync(HttpMethod.Put, "tenant/logo", Image(logo, "image/png"), await TokenAsync());
            Consumer.NoContent(set);
            Assert.True((await SettingsAsync()).GetProperty("hasLogo").GetBoolean());

            using var served = await server.Http.GetAsync(server.Url("Auth/Branding/Logo"), Consumer.Cancellation);
            Assert.Equal(HttpStatusCode.OK, served.StatusCode);
            Assert.Equal("image/png", served.Content.Headers.ContentType?.MediaType);
            Assert.Equal(["nosniff"], served.Headers.GetValues("X-Content-Type-Options"));
            Assert.Equal(logo, await served.Content.ReadAsByteArrayAsync(Consumer.Cancellation));

            using var removed = await _consumer.AdminAsync(HttpMethod.Delete, "tenant/logo", token: await TokenAsync());
            Consumer.NoContent(removed);
            Assert.False((await SettingsAsync()).GetProperty("hasLogo").GetBoolean());
        }
        finally
        {
            if (previous is { } kept)
            {
                using var restored = await _consumer.AdminAsync(HttpMethod.Put, "tenant/logo", Image(kept.Content, kept.Type), await TokenAsync());
                Consumer.NoContent(restored);
            }
        }
    }

    [Fact]
    public async Task An_svg_logo_answers_400_validation_failed()
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Put, "tenant/logo",
            Image("<svg xmlns=\"http://www.w3.org/2000/svg\"/>"u8.ToArray(), "image/svg+xml"), await TokenAsync());

        await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
    }

    [Fact]
    public async Task An_email_template_is_saved_read_and_reset_to_authserver_s()
    {
        const string path = "tenant/email-templates/password_reset/en";
        var before = await TemplateAsync(path);
        try
        {
            using var saved = await _consumer.AdminAsync(HttpMethod.Put, path,
                new { subject = "Contract: a new password", body = "Hello {{first_name}},\n\n{{link}}\n\nIt works for {{expires}}." }, await TokenAsync());
            var custom = await Consumer.JsonAsync(saved, HttpStatusCode.OK);
            using var listed = await _consumer.AdminAsync(HttpMethod.Get, "tenant/email-templates", token: await TokenAsync());
            var items = Consumer.Items(await Consumer.JsonAsync(listed, HttpStatusCode.OK)).ToList();
            using var reset = await _consumer.AdminAsync(HttpMethod.Delete, path, token: await TokenAsync());
            Consumer.NoContent(reset);
            var afterReset = await TemplateAsync(path);

            Assert.Equal("password_reset", custom.GetProperty("message").GetString());
            Assert.Equal("en", custom.GetProperty("language").GetString());
            Assert.Equal("Contract: a new password", custom.GetProperty("subject").GetString());
            Assert.True(custom.GetProperty("custom").GetBoolean());
            Assert.Equal(JsonValueKind.String, custom.GetProperty("updatedAt").ValueKind);
            Assert.Contains(items, item => item.GetProperty("message").GetString() == "password_reset" && item.GetProperty("language").GetString() == "en");
            Assert.False(afterReset.GetProperty("custom").GetBoolean());
            Assert.Contains("{{link}}", afterReset.GetProperty("body").GetString());
        }
        finally
        {
            await RestoreAsync(path, before);
        }
    }

    [Theory]
    [InlineData("Contract", "No link here.")]
    [InlineData("Contract", "{{link}} {{unknown}}")]
    [InlineData("Contract {{link}}", "{{link}}")]
    public async Task A_template_the_rules_refuse_answers_400_validation_failed(string subject, string body) =>
        await RefusedAsync("tenant/email-templates/password_reset/en", new { subject, body });

    // ADR-0017 and ADR-0018: names go only into the password link an administrator sends. Each body's only fault is the names.
    [Theory]
    [InlineData("invitation", "Hello {{first_name}} {{last_name}},\n\n{{link}}")]
    [InlineData("registration", "Hello {{first_name}} {{last_name}},\n\n{{link}}")]
    [InlineData("email_verification", "Hello {{first_name}} {{last_name}},\n\n{{link}}")]
    [InlineData("account_setup_requested", "Hello {{first_name}} {{last_name}},\n\n{{link}}")]
    [InlineData("email_change", "Hello {{first_name}} {{last_name}},\n\n{{link}}")]
    [InlineData("password_reset_requested", "Hello {{first_name}} {{last_name}},\n\n{{link}}")]
    [InlineData("email_changed", "Hello {{first_name}} {{last_name}}, it changed on {{changed_at}}.")]
    public async Task Names_in_any_email_but_an_administrator_s_password_link_answer_400_validation_failed(string message, string body) =>
        await RefusedAsync($"tenant/email-templates/{message}/en", new { subject = "Contract", body });

    [Theory]
    [InlineData("welcome/en")]
    [InlineData("password_reset/xx")]
    public async Task An_unknown_message_or_language_answers_404(string template)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Get, $"tenant/email-templates/{template}", token: await TokenAsync());

        await Consumer.ProblemAsync(response, HttpStatusCode.NotFound, "email_template.not_found");
    }

    private Task<string> TokenAsync() => _consumer.AdminTokenAsync(Consumer.TenantManage);

    // A new token's, never a cached one's.
    private async Task<int> ExpiresInAsync()
    {
        using var response = await _consumer.ClientCredentialsAsync(server.Client, Consumer.TenantManage);
        return (await Consumer.JsonAsync(response, HttpStatusCode.OK)).GetProperty("expires_in").GetInt32();
    }

    private async Task<JsonElement> SettingsAsync()
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Get, "tenant", token: await TokenAsync());
        return await Consumer.JsonAsync(response, HttpStatusCode.OK);
    }

    private async Task<JsonElement> TemplateAsync(string path)
    {
        using var response = await _consumer.AdminAsync(HttpMethod.Get, path, token: await TokenAsync());
        return await Consumer.JsonAsync(response, HttpStatusCode.OK);
    }

    // A template the server must refuse. A server that saves it anyway gets the shared tenant's template back.
    private async Task RefusedAsync(string path, object template)
    {
        var before = await TemplateAsync(path);
        using var response = await _consumer.AdminAsync(HttpMethod.Put, path, template, await TokenAsync());
        try
        {
            await Consumer.ProblemAsync(response, HttpStatusCode.BadRequest, "validation_failed");
        }
        finally
        {
            if (response.IsSuccessStatusCode)
                await RestoreAsync(path, before);
        }
    }

    // Puts back the template as it was read before a test: the tenant's own, or AuthServer's.
    private async Task RestoreAsync(string path, JsonElement before)
    {
        if (before.GetProperty("custom").GetBoolean())
        {
            using var restored = await _consumer.AdminAsync(HttpMethod.Put, path,
                new { subject = before.GetProperty("subject").GetString(), body = before.GetProperty("body").GetString() }, await TokenAsync());
            await Consumer.JsonAsync(restored, HttpStatusCode.OK);
        }
        else
        {
            Consumer.NoContent(await _consumer.AdminAsync(HttpMethod.Delete, path, token: await TokenAsync()));
        }
    }

    private async Task<HttpResponseMessage> PatchAsync(string json) =>
        await _consumer.AdminAsync(HttpMethod.Patch, "tenant", Consumer.MergePatch(json), await TokenAsync());

    private async Task<(byte[] Content, string Type)> LogoAsync()
    {
        using var served = await server.Http.GetAsync(server.Url("Auth/Branding/Logo"), Consumer.Cancellation);
        Assert.Equal(HttpStatusCode.OK, served.StatusCode);
        return (await served.Content.ReadAsByteArrayAsync(Consumer.Cancellation), served.Content.Headers.ContentType!.MediaType!);
    }

    // A PNG's signature, then bytes unique to this run: the server checks the first bytes and never decodes the image.
    private static byte[] Png() => [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, .. Guid.NewGuid().ToByteArray()];

    private static ByteArrayContent Image(byte[] content, string type)
    {
        var image = new ByteArrayContent(content);
        image.Headers.ContentType = new MediaTypeHeaderValue(type);
        return image;
    }
}
