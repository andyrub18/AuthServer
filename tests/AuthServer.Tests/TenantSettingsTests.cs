using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;

namespace AuthServer.Tests;

/// <summary>ADR-0016: a tenant's languages and branding, as its administrators change them; ADR-0021: its requirement of a second factor;
/// ADR-0024: the length of its users' new passwords.</summary>
public sealed class TenantSettingsTests
{
    private static readonly byte[] Png = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3];

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_tenant_starts_with_english_alone()
    {
        var (service, _, _, _) = Service();

        var settings = await service.GetAsync(Cancellation);

        Assert.Equal(["en"], settings.Languages);
        Assert.Equal("en", settings.DefaultLanguage);
        Assert.Null(settings.AccentColor);
        Assert.Null(settings.EmailSenderName);
        Assert.Null(settings.Logo);
    }

    [Fact]
    public async Task Changes_are_saved_and_recorded_by_the_fields_that_changed()
    {
        var (service, tenants, _, audit) = Service();

        var result = await service.UpdateAsync(
            new TenantSettingsChange(["ht", "en", "ht"], "ht", "#8A1C7C", "  Acme Support "), Cancellation);
        var unchanged = await service.UpdateAsync(new TenantSettingsChange(AccentColor: "#8a1c7c"), Cancellation);

        Assert.True(result.Succeeded && unchanged.Succeeded);
        var tenant = tenants.Tenant;
        Assert.Equal(["en", "ht"], tenant.Languages);
        Assert.Equal("ht", tenant.DefaultLanguage);
        Assert.Equal("#8a1c7c", tenant.AccentColor);
        Assert.Equal("Acme Support", tenant.EmailSenderName);
        var recorded = Assert.Single(audit.Events);
        Assert.Equal(AuditActions.TenantSettingsChanged, recorded.Action);
        Assert.Equal("languages default_language accent_color email_sender_name", AuditService.DataOf(recorded)["fields"]);
    }

    [Fact]
    public async Task A_second_factor_is_optional_until_the_tenant_requires_it()
    {
        var (service, tenants, _, audit) = Service();
        Assert.Equal(MfaPolicy.Optional, (await service.GetAsync(Cancellation)).Mfa);

        var result = await service.UpdateAsync(new TenantSettingsChange(Mfa: MfaPolicy.Required), Cancellation);

        Assert.True(result.Succeeded);
        Assert.Equal(MfaPolicy.Required, tenants.Tenant.Mfa);
        Assert.Equal("mfa", AuditService.DataOf(Assert.Single(audit.Events))["fields"]);
    }

    [Fact]
    public async Task An_unknown_requirement_is_refused()
    {
        var (service, tenants, _, audit) = Service();

        var result = await service.UpdateAsync(new TenantSettingsChange(Mfa: (MfaPolicy)7), Cancellation);

        Assert.False(result.Succeeded);
        Assert.Equal(MfaPolicy.Optional, tenants.Tenant.Mfa);
        Assert.Empty(audit.Events);
    }

    [Fact]
    public async Task An_empty_value_goes_back_to_authserver_s_own()
    {
        var (service, tenants, _, _) = Service();
        await service.UpdateAsync(new TenantSettingsChange(AccentColor: "#000000", EmailSenderName: "Acme"), Cancellation);

        await service.UpdateAsync(new TenantSettingsChange(AccentColor: "", EmailSenderName: " "), Cancellation);

        Assert.Null(tenants.Tenant.AccentColor);
        Assert.Null(tenants.Tenant.EmailSenderName);
    }

    [Theory]
    [InlineData(new[] { "en", "es" }, "en", null, null)]
    [InlineData(new string[0], "en", null, null)]
    [InlineData(new[] { "en" }, "fr", null, null)]
    [InlineData(null, null, "red", null)]
    [InlineData(null, null, "#1234567", null)]
    [InlineData(null, null, null, "Acme\r\nBcc: x@example.test")]
    [InlineData(null, null, null, "Acme \u202Eknab")]
    [InlineData(null, null, null, "Ac\u200Bme")]
    [InlineData(null, null, null, "Acme\U000E0041")]
    public async Task A_refused_value_changes_nothing(string[]? languages, string? defaultLanguage, string? accent, string? senderName)
    {
        var (service, tenants, _, audit) = Service();

        var result = await service.UpdateAsync(new TenantSettingsChange(languages, defaultLanguage, accent, senderName), Cancellation);

        Assert.False(result.Succeeded);
        Assert.Equal(["en"], tenants.Tenant.Languages);
        Assert.Equal("en", tenants.Tenant.DefaultLanguage);
        Assert.Null(tenants.Tenant.AccentColor);
        Assert.Null(tenants.Tenant.EmailSenderName);
        Assert.Equal(0, tenants.Updates);
        Assert.Empty(audit.Events);
    }

    [Fact]
    public async Task New_passwords_have_15_characters_until_the_tenant_says_otherwise()
    {
        var (service, tenants, _, audit) = Service();
        Assert.Equal(15, (await service.GetAsync(Cancellation)).PasswordMinLength);

        var result = await service.UpdateAsync(new TenantSettingsChange(PasswordMinLength: 12), Cancellation);

        Assert.True(result.Succeeded);
        Assert.Equal(12, tenants.Tenant.PasswordMinLength);
        Assert.Equal("password_min_length", AuditService.DataOf(Assert.Single(audit.Events))["fields"]);
    }

    [Theory]
    [InlineData(7, false)]
    [InlineData(8, true)]
    [InlineData(64, true)]
    [InlineData(65, false)]
    public async Task The_shortest_password_is_from_8_to_64_characters(int length, bool accepted)
    {
        var (service, tenants, _, audit) = Service();

        var result = await service.UpdateAsync(new TenantSettingsChange(PasswordMinLength: length), Cancellation);

        Assert.Equal(accepted, result.Succeeded);
        Assert.Equal(accepted ? length : 15, tenants.Tenant.PasswordMinLength);
        Assert.Equal(accepted ? 1 : 0, audit.Events.Count);
    }

    [Fact]
    public async Task Dropping_the_default_language_is_refused()
    {
        var (service, _, _, _) = Service();
        await service.UpdateAsync(new TenantSettingsChange(["en", "fr"], "fr"), Cancellation);

        var result = await service.UpdateAsync(new TenantSettingsChange(Languages: ["en"]), Cancellation);

        Assert.Equal(["The default language is one of the enabled languages."], result.Errors);
    }

    [Fact]
    public async Task A_logo_is_saved_with_its_hash_and_recorded()
    {
        var (service, _, logos, audit) = Service();

        var result = await service.SetLogoAsync("image/PNG; charset=binary", Png, Cancellation);

        Assert.True(result.Succeeded);
        Assert.Equal(Branding.Png, logos.ContentType);
        Assert.Equal(Convert.ToHexStringLower(System.Security.Cryptography.SHA256.HashData(Png)), logos.ContentHash);
        Assert.Equal("logo", AuditService.DataOf(Assert.Single(audit.Events))["fields"]);
    }

    [Theory]
    [InlineData("image/svg+xml", "SVG")]
    [InlineData("text/html", "PNG, JPEG or WebP")]
    [InlineData(null, "PNG, JPEG or WebP")]
    [InlineData("image/jpeg", "isn't a image/jpeg image")]
    public async Task A_logo_that_isn_t_what_it_claims_is_refused(string? contentType, string error)
    {
        var (service, _, logos, audit) = Service();

        var result = await service.SetLogoAsync(contentType, Png, Cancellation);

        Assert.Contains(error, Assert.Single(result.Errors), StringComparison.Ordinal);
        Assert.Null(logos.ContentType);
        Assert.Empty(audit.Events);
    }

    [Fact]
    public async Task A_logo_has_at_most_200_kb()
    {
        var (service, _, _, _) = Service();
        var content = new byte[Branding.MaxLogoBytes + 1];
        Png.CopyTo(content, 0);

        Assert.False((await service.SetLogoAsync(Branding.Png, content, Cancellation)).Succeeded);
        Assert.True((await service.SetLogoAsync(Branding.Png, content[..Branding.MaxLogoBytes], Cancellation)).Succeeded);
    }

    private static (TenantSettingsService Service, FakeTenantStore Tenants, FakeLogoStore Logos, FakeAudit Audit) Service()
    {
        var tenant = new Tenant { Slug = "acme", DisplayName = "Acme" };
        var context = new TenantContext();
        context.Use(CurrentTenant.From(tenant));
        var tenants = new FakeTenantStore(tenant);
        var logos = new FakeLogoStore();
        var audit = new FakeAudit();
        return (new TenantSettingsService(tenants, logos, context, audit.Service, TimeProvider.System), tenants, logos, audit);
    }

    private sealed class FakeTenantStore(Tenant tenant) : ITenantStore
    {
        public Tenant Tenant { get; } = tenant;

        public int Updates { get; private set; }

        // A copy, as the database gives one: the service's changes count only once saved.
        public Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default) => Task.FromResult<Tenant?>(id == Tenant.Id
            ? new Tenant
            {
                Id = Tenant.Id,
                Slug = Tenant.Slug,
                DisplayName = Tenant.DisplayName,
                Languages = [.. Tenant.Languages],
                DefaultLanguage = Tenant.DefaultLanguage,
                AccentColor = Tenant.AccentColor,
                EmailSenderName = Tenant.EmailSenderName,
                Mfa = Tenant.Mfa,
                PasswordMinLength = Tenant.PasswordMinLength,
            }
            : null);

        public Task UpdateSettingsAsync(Tenant changed, CancellationToken cancellationToken = default)
        {
            Updates++;
            (Tenant.Languages, Tenant.DefaultLanguage, Tenant.AccentColor, Tenant.EmailSenderName, Tenant.Mfa, Tenant.PasswordMinLength) =
                ([.. changed.Languages], changed.DefaultLanguage, changed.AccentColor, changed.EmailSenderName, changed.Mfa, changed.PasswordMinLength);
            return Task.CompletedTask;
        }

        public Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<IReadOnlyList<Tenant>> ListPageAsync(Guid? after, int count, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }

    private sealed class FakeLogoStore : ITenantLogoStore
    {
        public string? ContentType { get; private set; }

        public string? ContentHash { get; private set; }

        public Task<TenantLogoInfo?> FindInfoAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(ContentType is null ? null : new TenantLogoInfo(ContentType, ContentHash!, DateTimeOffset.UnixEpoch));

        public Task<TenantLogo?> FindAsync(CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task SaveAsync(string contentType, byte[] content, string contentHash, DateTimeOffset updatedAt, CancellationToken cancellationToken = default)
        {
            (ContentType, ContentHash) = (contentType, contentHash);
            return Task.CompletedTask;
        }

        public Task<bool> DeleteAsync(CancellationToken cancellationToken = default)
        {
            var had = ContentType is not null;
            (ContentType, ContentHash) = (null, null);
            return Task.FromResult(had);
        }
    }
}
