using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Localization;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using AuthServer.Core.Users;

namespace AuthServer.Tests;

/// <summary>
/// ADR-0016: tenants write plain text with fixed placeholders, checked on save; AuthServer renders it, substitution only, with
/// everything HTML-encoded, in the recipient's language and the tenant's look.
/// </summary>
public sealed class EmailTemplateTests
{
    private static readonly EmailLook Look = new("Acme", LogoUrl: null, Core.Theming.Look.BuiltIn);

    private static readonly Dictionary<string, string> Values = new()
    {
        [EmailPlaceholders.Tenant] = "Acme",
        [EmailPlaceholders.FirstName] = "Ana",
        [EmailPlaceholders.LastName] = "Pierre",
        [EmailPlaceholders.Expires] = "7 days",
    };

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    // Rendering

    [Fact]
    public void Markup_the_tenant_wrote_and_values_arrive_encoded()
    {
        var values = new Dictionary<string, string>(Values) { [EmailPlaceholders.FirstName] = "<img src=x onerror=alert(1)>" };

        var email = EmailRenderer.Render(
            "Hi", "<b>Welcome</b> {{first_name}} <a href=\"https://evil.example\">here</a>\n\n{{link}}", values, "https://id.example/t/acme/x?token=a&b", Look, "en");

        Assert.DoesNotContain("<b>", email.HtmlBody);
        Assert.DoesNotContain("<img src=x", email.HtmlBody);
        Assert.DoesNotContain("href=\"https://evil.example\"", email.HtmlBody);
        Assert.Contains("&lt;b&gt;Welcome&lt;/b&gt;", email.HtmlBody);
        Assert.Contains("&lt;img src=x onerror=alert(1)&gt;", email.HtmlBody);
        Assert.Contains("href=\"https://id.example/t/acme/x?token=a&amp;b\"", email.HtmlBody);
    }

    [Fact]
    public void A_rendered_email_prints_none_of_its_text()
    {
        var rendered = EmailRenderer.Render("Hello {{first_name}}", "{{link}}", Values, "https://id.example/t/acme/x?token=the-secret", Look, "en");

        Assert.Equal("RenderedEmail", rendered.ToString());
    }

    [Fact]
    public void A_link_placeholder_inside_a_value_stays_text()
    {
        var values = new Dictionary<string, string>(Values) { [EmailPlaceholders.FirstName] = "{{link}}" };

        var email = EmailRenderer.Render("Hi {{first_name}}", "Hello {{first_name}}\n\n{{link}}", values, "https://id.example/link", Look, "en");

        Assert.Equal("Hi {{link}}", email.Subject);
        Assert.Equal("Hello {{link}}\n\nhttps://id.example/link", email.TextBody);
        Assert.Single(System.Text.RegularExpressions.Regex.Matches(email.HtmlBody, "href="));
    }

    [Fact]
    public void A_subject_loses_its_control_characters()
    {
        var values = new Dictionary<string, string>(Values) { [EmailPlaceholders.Tenant] = "Acme\r\nBcc: someone@example.test" };

        var email = EmailRenderer.Render("Welcome to {{tenant}}", "{{link}}", values, "https://id.example/link", Look, "en");

        Assert.Equal("Welcome to AcmeBcc: someone@example.test", email.Subject);
    }

    [Fact]
    public void The_link_becomes_a_button_in_the_accent_color_labeled_with_the_subject_then_the_address()
    {
        var email = EmailRenderer.Render(
            "Set up your account", "Hello\n\n{{link}}", Values, "https://id.example/link", Look with { Style = StyleOf(accent: "#8a1c7c") }, "ht");

        Assert.Contains("background:#8a1c7c", email.HtmlBody);
        Assert.Matches("<a href=\"https://id.example/link\"[^>]*>Set up your account</a><br><span[^>]*>https://id.example/link</span>", email.HtmlBody);
        Assert.Contains("<html lang=\"ht\">", email.HtmlBody);
    }

    [Fact]
    public void Blank_lines_make_paragraphs_and_line_breaks_stay()
    {
        var email = EmailRenderer.Render("S", "First line\nsecond line\r\n\r\n  \nNext paragraph\n\n{{link}}", Values, "https://id.example/l", Look, "en");

        Assert.Contains(">First line<br>second line</p>", email.HtmlBody);
        Assert.Contains(">Next paragraph</p>", email.HtmlBody);
    }

    [Fact]
    public void The_logo_shows_with_the_tenant_s_name_as_its_text_and_without_one_the_name_does()
    {
        var withLogo = EmailRenderer.Render("S", "{{link}}", Values, "https://id.example/l", Look with { LogoUrl = "https://id.example/t/acme/Auth/Branding/Logo?v=1" }, "en");
        var without = EmailRenderer.Render("S", "{{link}}", Values, "https://id.example/l", Look with { TenantName = "A & B" }, "en");

        Assert.Contains("<img src=\"https://id.example/t/acme/Auth/Branding/Logo?v=1\" alt=\"Acme\"", withLogo.HtmlBody);
        Assert.Contains(">A &amp; B</strong>", without.HtmlBody);
    }

    [Fact]
    public void A_theme_s_colors_fonts_and_corners_dress_the_email()
    {
        var theme = new Theme("harbor",
            new ThemeColors { Accent = "#0b6e4f", Background = "#eef4f1", Surface = "#fdfefe", Text = "#17211d", Muted = "#55645d" },
            Fonts: ["Trebuchet MS", "sans-serif"], CornerRadius: 1);

        var email = EmailRenderer.Render("S", "Hi\n\n{{link}}", Values, "https://id.example/l", Look with { Style = StyleOf(theme) }, "en");

        Assert.Contains("<body style=\"margin:0;padding:0;background:#eef4f1\">", email.HtmlBody);
        Assert.Contains("background:#fdfefe;border-radius:1px;border-top:4px solid #0b6e4f\"", email.HtmlBody);
        Assert.Contains("border-radius:0px;background:#0b6e4f;color:#ffffff;", email.HtmlBody);
        Assert.Contains("color:#55645d;word-break", email.HtmlBody);
        Assert.Contains("font-family:'Trebuchet MS', sans-serif;font-size:15px;line-height:1.5;color:#17211d\"", email.HtmlBody);
        // Every style attribute ends where it should: a font's quotes don't close one.
        Assert.DoesNotMatch("style=\"[^\"]*\"[^ >]", email.HtmlBody);
    }

    [Fact]
    public void A_dark_theme_s_email_puts_the_logo_on_a_white_plate_and_a_light_one_s_doesn_t()
    {
        var dark = new Theme("night", new ThemeColors
        {
            Background = "#141821",
            Surface = "#1d2330",
            Text = "#e6e9ef",
            Muted = "#a3adbd",
            Border = "#3a4252",
        });
        var look = Look with { LogoUrl = "https://id.example/logo" };

        var onDark = EmailRenderer.Render("S", "{{link}}", Values, "https://id.example/l", look with { Style = StyleOf(dark) }, "en");
        var onLight = EmailRenderer.Render("S", "{{link}}", Values, "https://id.example/l", look, "en");

        Assert.Contains("border:0;background:#ffffff;padding:4px 8px;border-radius:6px\">", onDark.HtmlBody);
        Assert.Contains("max-width:240px;border:0\">", onLight.HtmlBody);
    }

    private static Look StyleOf(Theme? theme = null, string? accent = null) =>
        new ThemeCatalog(theme is null ? [] : [theme]).LookOf(
            new CurrentTenant(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed) { Theme = theme?.Name, AccentColor = accent });

    // Rules on save

    [Theory]
    [InlineData("Welcome {{tenant}}", "Hi {{first_nam}}\n\n{{link}}", "holds {{first_nam}}")]
    [InlineData("Welcome", "No link here", "exactly once")]
    [InlineData("Welcome", "{{link}} and {{link}}", "exactly once")]
    [InlineData("Your {{link}}", "{{link}}", "can't hold {{link}}")]
    [InlineData("Two\nlines", "{{link}}", "one line")]
    [InlineData("", "{{link}}", "subject is required")]
    [InlineData("Welcome", " ", "body is required")]
    [InlineData("Welcome", "{{changed_at}} {{link}}", "holds {{changed_at}}")]
    [InlineData("Wel\0come", "{{link}}", "null character")]
    [InlineData("Welcome", "{{link}}\0", "null character")]
    public void A_template_that_would_mislead_users_is_refused(string subject, string body, string error) =>
        Assert.Contains(EmailTemplateRules.Validate(EmailMessages.Invitation, subject, body), message => message.Contains(error, StringComparison.Ordinal));

    [Fact]
    public void The_notice_to_an_old_address_has_no_link()
    {
        Assert.Contains(EmailTemplateRules.Validate(EmailMessages.EmailChanged, "Changed", "Use {{link}}"),
            message => message.Contains("holds {{link}}", StringComparison.Ordinal));
        Assert.Empty(EmailTemplateRules.Validate(EmailMessages.EmailChanged, "Changed", "Changed on {{changed_at}} at {{tenant}}."));
    }

    [Fact]
    public void A_subject_and_a_body_have_their_limits()
    {
        Assert.Empty(EmailTemplateRules.Validate(EmailMessages.Invitation, new string('s', 200), new string('b', 4992) + "{{link}}"));
        Assert.NotEmpty(EmailTemplateRules.Validate(EmailMessages.Invitation, new string('s', 201), "{{link}}"));
        Assert.NotEmpty(EmailTemplateRules.Validate(EmailMessages.Invitation, "S", new string('b', 4993) + "{{link}}"));
    }

    [Theory]
    [InlineData(EmailMessages.Invitation)]
    [InlineData(EmailMessages.Registration)]
    [InlineData(EmailMessages.EmailVerification)]
    [InlineData(EmailMessages.AccountSetupRequested)]
    [InlineData(EmailMessages.EmailChange)]
    [InlineData(EmailMessages.PasswordResetRequested)]
    [InlineData(EmailMessages.EmailChanged)]
    public void Names_are_refused_in_every_email_but_an_administrator_s_password_link(string message)
    {
        foreach (var name in new[] { "{{first_name}}", "{{last_name}}" })
        {
            Assert.Contains(EmailTemplateRules.Validate(message, "Hello " + name, "{{link}}"),
                error => error.Contains("subject holds " + name, StringComparison.Ordinal));
            Assert.Contains(EmailTemplateRules.Validate(message, "Hello", "Hello " + name + "\n\n{{link}}"),
                error => error.Contains("body holds " + name, StringComparison.Ordinal));
        }
    }

    [Fact]
    public void Registration_s_email_has_a_link_and_no_names() =>
        Assert.Equal(["tenant", "link", "expires"], EmailMessages.PlaceholdersOf(EmailMessages.Registration));

    [Fact]
    public void Names_are_accepted_in_an_administrator_s_password_link() =>
        Assert.Empty(EmailTemplateRules.Validate(
            EmailMessages.PasswordReset, "Hello {{first_name}} {{last_name}}", "Hello {{first_name}} {{last_name}}\n\n{{link}}"));

    [Fact]
    public void Every_default_template_passes_the_rules_in_every_language()
    {
        foreach (var message in EmailMessages.All)
        {
            foreach (var language in Languages.Shipped)
            {
                var template = EmailTemplateService.Default(message, language);
                Assert.Empty(EmailTemplateRules.Validate(message, template.Subject, template.Body));
            }
        }
    }

    // Saving and resetting

    [Fact]
    public async Task Saving_records_the_message_language_and_action_but_not_the_text()
    {
        var (service, store, audit) = TemplateService();

        var saved = await service.SaveAsync(EmailMessages.Invitation, "ht", "  Byenveni  ", "Bonjou\r\n\r\n{{link}}\r\n", Cancellation);
        var reset = await service.ResetAsync(EmailMessages.Invitation, "ht", Cancellation);
        var resetAgain = await service.ResetAsync(EmailMessages.Invitation, "ht", Cancellation);

        Assert.True(saved.Succeeded && reset.Succeeded && resetAgain.Succeeded);
        Assert.Equal(("Byenveni", "Bonjou\n\n{{link}}"), (store.LastSaved!.Subject, store.LastSaved.Body));
        Assert.Equal(2, audit.Events.Count);
        Assert.All(audit.Events, e => Assert.Equal(AuditActions.TenantEmailTemplateChanged, e.Action));
        Assert.Equal(
            ["action=saved language=ht message=invitation", "action=reset language=ht message=invitation"],
            audit.Events.Select(e => string.Join(' ', AuditService.DataOf(e).OrderBy(d => d.Key, StringComparer.Ordinal).Select(d => $"{d.Key}={d.Value}"))));
    }

    [Theory]
    [InlineData("welcome", "en")]
    [InlineData("invitation", "es")]
    [InlineData("invitation", "EN")]
    public async Task An_unknown_message_or_language_is_not_found(string message, string language)
    {
        var (service, _, audit) = TemplateService();

        Assert.Equal(EmailTemplateService.NotFound.Code, (await service.SaveAsync(message, language, "S", "{{link}}", Cancellation)).Code);
        Assert.Equal(EmailTemplateService.NotFound.Code, (await service.ResetAsync(message, language, Cancellation)).Code);
        Assert.Null(await service.GetAsync(message, language, Cancellation));
        Assert.Empty(audit.Events);
    }

    // Composing

    [Fact]
    public async Task An_email_goes_in_its_recipient_s_language_when_the_tenant_enables_it()
    {
        var composer = Composer(Tenant(languages: ["en", "ht"], defaultLanguage: "en"), out _);

        var creole = await composer.ComposeAsync(EmailMessages.Invitation, Recipient("ht-HT"), "https://id.example/l", TimeSpan.FromDays(7), cancellationToken: Cancellation);
        var french = await composer.ComposeAsync(EmailMessages.Invitation, Recipient("fr"), "https://id.example/l", TimeSpan.FromDays(7), cancellationToken: Cancellation);

        Assert.Equal("Konfigire kont ou", creole.Subject);
        Assert.Contains("Lyen an bon pandan 7 jou.", creole.TextBody);
        Assert.Equal("Set up your account", french.Subject);
    }

    [Fact]
    public async Task A_recipient_without_a_language_gets_the_tenant_s_default()
    {
        var composer = Composer(Tenant(languages: ["en", "fr"], defaultLanguage: "fr"), out _);

        var email = await composer.ComposeAsync(EmailMessages.PasswordReset, Recipient(null), "https://id.example/l", TimeSpan.FromHours(1), cancellationToken: Cancellation);

        Assert.Equal("Choisissez un nouveau mot de passe", email.Subject);
        Assert.Contains("1 heure", email.TextBody);
    }

    [Fact]
    public async Task The_tenant_s_template_replaces_the_default_and_its_sender_name_and_logo_come_along()
    {
        var composer = Composer(Tenant(languages: ["en", "ht"], defaultLanguage: "en", senderName: "Acme Support", accent: "#8a1c7c"), out var store);
        store.Templates[(EmailMessages.Invitation, "ht")] = new EmailTemplate
        {
            Message = EmailMessages.Invitation,
            Language = "ht",
            Subject = "Byenveni nan {{tenant}}",
            Body = "Bonjou!\n\n{{link}}",
        };

        var email = await composer.ComposeAsync(EmailMessages.Invitation, Recipient("ht"), "https://id.example/l", TimeSpan.FromDays(7), cancellationToken: Cancellation);

        Assert.Equal(("ana@example.test", "Byenveni nan Acme", "Acme Support"), (email.To, email.Subject, email.SenderName));
        Assert.Equal("Bonjou!\n\nhttps://id.example/l", email.TextBody);
        Assert.Contains("background:#8a1c7c", email.HtmlBody);
        Assert.Contains("src=\"https://id.example/t/acme/Auth/Branding/Logo?v=0123456789abcdef\"", email.HtmlBody);
    }

    [Fact]
    public async Task The_notice_to_an_old_address_says_when_in_utc_without_a_link()
    {
        var composer = Composer(Tenant(languages: ["en"], defaultLanguage: "en"), out _);
        var user = new User { Email = "new@example.test", FirstName = "Ana", Language = "en" };

        var notice = await composer.ComposeAsync(
            EmailMessages.EmailChanged, EmailRecipient.For(user, "old@example.test", addressProven: true),
            changedAt: new DateTimeOffset(2026, 12, 15, 10, 30, 0, TimeSpan.FromHours(2)), cancellationToken: Cancellation);

        Assert.Equal(("old@example.test", "Your email address was changed"), (notice.To, notice.Subject));
        Assert.StartsWith("The email address of your account at Acme was changed on 2026-12-15 08:30 UTC.", notice.TextBody);
        Assert.DoesNotContain("new@example.test", notice.TextBody + notice.HtmlBody);
        Assert.DoesNotContain("href=", notice.HtmlBody);
    }

    // Names (ADR-0017, ADR-0018)

    [Fact]
    public void A_user_s_own_address_is_proven_once_confirmed_and_any_other_only_when_its_caller_says_so()
    {
        var user = new User { Email = "ana@example.test", FirstName = "Ana" };

        Assert.False(EmailRecipient.For(user).AddressProven);
        user.EmailConfirmed = true;
        Assert.True(EmailRecipient.For(user).AddressProven);
        Assert.False(EmailRecipient.For(user, "new@example.test", addressProven: false).AddressProven);
        Assert.True(EmailRecipient.For(user, "old@example.test", addressProven: true).AddressProven);
        Assert.False(new EmailRecipient("ana@example.test", "Ana", null, null).AddressProven);
    }

    [Fact]
    public async Task No_email_to_an_unproven_address_holds_the_names_even_when_its_template_uses_them()
    {
        var composer = Composer(Tenant(languages: ["en"], defaultLanguage: "en"), out var store);
        foreach (var message in EmailMessages.All)
        {
            store.Templates[(message, "en")] = WithNames(message);
            var email = await ComposeAsync(composer, message, Chosen(proven: false));

            Assert.Equal("Hello", email.Subject.TrimEnd());
            AssertNoNames(email);
        }
    }

    [Fact]
    public async Task A_proven_address_gets_the_names_only_in_the_emails_that_offer_them()
    {
        var composer = Composer(Tenant(languages: ["en"], defaultLanguage: "en"), out var store);
        foreach (var message in EmailMessages.All)
        {
            store.Templates[(message, "en")] = WithNames(message);
            var email = await ComposeAsync(composer, message, Chosen(proven: true));

            if (EmailMessages.OffersNames(message))
                Assert.Equal("Hello Call +1 555 0100 at evil.example", email.Subject);
            else
                AssertNoNames(email);
        }
    }

    [Fact]
    public async Task A_confirmed_user_is_greeted_by_name_in_an_administrator_s_password_link_alone()
    {
        var composer = Composer(Tenant(languages: ["en"], defaultLanguage: "en"), out var store);
        var user = new User { Email = "ana@example.test", EmailConfirmed = true, FirstName = "Ana", LastName = "Pierre" };
        foreach (var message in new[] { EmailMessages.PasswordReset, EmailMessages.PasswordResetRequested, EmailMessages.EmailChanged })
            store.Templates[(message, "en")] = WithNames(message);

        var administrators = await ComposeAsync(composer, EmailMessages.PasswordReset, EmailRecipient.For(user));
        var requested = await ComposeAsync(composer, EmailMessages.PasswordResetRequested, EmailRecipient.For(user));
        var notice = await ComposeAsync(composer, EmailMessages.EmailChanged, EmailRecipient.For(user, "old@example.test", addressProven: true));

        Assert.Equal("Hello Ana Pierre", administrators.Subject);
        Assert.StartsWith("Dear Ana Pierre,", administrators.TextBody);
        Assert.All([requested, notice], email =>
        {
            Assert.Equal("Hello", email.Subject.TrimEnd());
            Assert.DoesNotContain("Pierre", email.TextBody + email.HtmlBody, StringComparison.Ordinal);
        });
    }

    [Fact]
    public async Task The_preview_shows_sample_names_only_where_the_email_offers_them()
    {
        var composer = Composer(Tenant(languages: ["en"], defaultLanguage: "en"), out _);

        var reset = await composer.PreviewAsync(EmailMessages.PasswordReset, "en", "Hi {{first_name}}", "{{link}}", "https://id.example/l", Cancellation);
        var invitation = await composer.PreviewAsync(EmailMessages.Invitation, "en", "Hi {{first_name}}", "{{link}}", "https://id.example/l", Cancellation);

        Assert.Equal("Hi Alex", reset.Subject);
        Assert.Equal("Hi", invitation.Subject.TrimEnd());
    }

    // Names someone else chose, as an open sign-up or a product's "invite a colleague" lets them, on a user whose address is
    // confirmed or not.
    private static EmailRecipient Chosen(bool proven) => EmailRecipient.For(new User
    {
        Email = "someone@example.test",
        EmailConfirmed = proven,
        FirstName = "Call +1 555 0100",
        LastName = "at evil.example",
        Language = "en",
    });

    // A template as one stored before ADR-0017 could be, with names in every message.
    private static EmailTemplate WithNames(string message) => new()
    {
        Message = message,
        Language = "en",
        Subject = "Hello {{first_name}} {{last_name}}",
        Body = "Dear {{first_name}} {{last_name}},\n\n" + (EmailMessages.HasLink(message) ? "{{link}}" : "It changed on {{changed_at}}."),
    };

    private static Task<EmailMessage> ComposeAsync(EmailComposer composer, string message, EmailRecipient recipient) =>
        EmailMessages.HasLink(message)
            ? composer.ComposeAsync(message, recipient, "https://id.example/l", TimeSpan.FromHours(1), cancellationToken: Cancellation)
            : composer.ComposeAsync(message, recipient, changedAt: DateTimeOffset.UnixEpoch, cancellationToken: Cancellation);

    private static void AssertNoNames(EmailMessage email) =>
        Assert.All([email.Subject, email.TextBody, email.HtmlBody], part =>
        {
            Assert.DoesNotContain("555 0100", part, StringComparison.Ordinal);
            Assert.DoesNotContain("evil.example", part, StringComparison.Ordinal);
            Assert.DoesNotContain("{{", part, StringComparison.Ordinal);
            Assert.DoesNotContain("_name", part, StringComparison.Ordinal);
        });

    private static EmailRecipient Recipient(string? language) => new("ana@example.test", "Ana", "Pierre", language);

    private static CurrentTenant Tenant(IReadOnlyList<string> languages, string defaultLanguage, string? senderName = null, string? accent = null) =>
        new(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed)
        {
            Languages = languages,
            DefaultLanguage = defaultLanguage,
            EmailSenderName = senderName,
            AccentColor = accent,
        };

    private static EmailComposer Composer(CurrentTenant tenant, out FakeTemplateStore store)
    {
        var context = new TenantContext();
        context.Use(tenant);
        store = new FakeTemplateStore();
        return new EmailComposer(context, store, new FakeLogoStore(), new FakePublicUrls(), new ThemeCatalog([]));
    }

    private static (EmailTemplateService Service, FakeTemplateStore Store, FakeAudit Audit) TemplateService()
    {
        var context = new TenantContext();
        context.Use(new CurrentTenant(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed));
        var store = new FakeTemplateStore();
        var audit = new FakeAudit();
        return (new EmailTemplateService(store, context, audit.Service, TimeProvider.System), store, audit);
    }

    internal sealed class FakeTemplateStore : IEmailTemplateStore
    {
        public Dictionary<(string, string), EmailTemplate> Templates { get; } = [];

        public EmailTemplate? LastSaved { get; private set; }

        public Task<EmailTemplate?> FindAsync(string message, string language, CancellationToken cancellationToken = default) =>
            Task.FromResult(Templates.GetValueOrDefault((message, language)));

        public Task<IReadOnlyList<EmailTemplate>> ListAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<EmailTemplate>>([.. Templates.Values]);

        public Task SaveAsync(string message, string language, string subject, string body, DateTimeOffset updatedAt, CancellationToken cancellationToken = default)
        {
            LastSaved = new EmailTemplate { Message = message, Language = language, Subject = subject, Body = body, UpdatedAt = updatedAt };
            Templates[(message, language)] = LastSaved;
            return Task.CompletedTask;
        }

        public Task<bool> DeleteAsync(string message, string language, CancellationToken cancellationToken = default) =>
            Task.FromResult(Templates.Remove((message, language)));
    }

    internal sealed class FakeLogoStore : ITenantLogoStore
    {
        public Task<TenantLogoInfo?> FindInfoAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<TenantLogoInfo?>(new TenantLogoInfo(Branding.Png, "0123456789abcdef" + new string('0', 48), DateTimeOffset.UnixEpoch));

        public Task<TenantLogo?> FindAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task SaveAsync(string contentType, byte[] content, string contentHash, DateTimeOffset updatedAt, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<bool> DeleteAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    internal sealed class FakePublicUrls : ITenantPublicUrls
    {
        public string? Logo(CurrentTenant tenant, TenantLogoInfo logo) => $"https://id.example/t/{tenant.Slug}/Auth/Branding/Logo?v={logo.Version}";
    }
}
