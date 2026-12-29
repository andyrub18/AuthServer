using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;

namespace AuthServer.Tests;

public sealed class TenantTests
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("acme")]
    [InlineData("a1")]
    [InlineData("acme-europe")]
    [InlineData("0123456789012345678901234567890123456789012345678901234567890ab")]
    public void Lowercase_slugs_of_2_to_63_characters_are_valid(string slug) =>
        Assert.Empty(TenantService.Validate(slug, "Acme"));

    [Theory]
    [InlineData("a")]
    [InlineData("Acme")]
    [InlineData("-acme")]
    [InlineData("acme-")]
    [InlineData("ac me")]
    [InlineData("acme.eu")]
    [InlineData("acmé")]
    [InlineData("0123456789012345678901234567890123456789012345678901234567890abc")]
    public void Other_slugs_are_refused(string slug) =>
        Assert.Equal(["A slug has 2 to 63 characters: lowercase letters, digits, and hyphens inside."], TenantService.Validate(slug, "Acme"));

    [Fact]
    public void The_system_slug_is_reserved() =>
        Assert.Equal(["'system' is reserved for the operators' tenant."], TenantService.Validate(Tenant.SystemSlug, "Operators"));

    [Fact]
    public void A_tenant_needs_a_display_name_of_at_most_200_characters()
    {
        Assert.Equal(["A display name is required."], TenantService.Validate("acme", "  "));
        Assert.Equal(["A display name has at most 200 characters."], TenantService.Validate("acme", new string('a', 201)));
    }

    [Fact]
    public async Task Two_tenants_cannot_share_a_slug()
    {
        var service = Service(new FakeTenantStore());
        await service.CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed), Cancellation);

        var duplicate = await service.CreateAsync(new TenantInput("acme", "Another Acme", SignUpMode.Closed), Cancellation);

        Assert.Equal(TenantService.SlugTaken.Code, duplicate.Code);
    }

    [Theory]
    [InlineData(TenantStatus.Suspended, SignUpMode.Closed)]
    [InlineData(TenantStatus.Active, SignUpMode.Open)]
    public async Task The_system_tenant_cannot_be_suspended_or_opened_to_sign_up(TenantStatus status, SignUpMode signUp)
    {
        var service = Service(new FakeTenantStore());
        var system = await service.EnsureSystemTenantAsync(Cancellation);

        var result = await service.UpdateAsync(system.Id, new TenantUpdate("Operators", signUp, status, Theme: null), Cancellation);

        Assert.False(result.Succeeded);
        Assert.Equal(TenantStatus.Active, system.Status);
        Assert.Equal(SignUpMode.Closed, system.SignUp);
    }

    [Fact]
    public async Task Tenants_are_listed_a_page_at_a_time_with_a_cursor()
    {
        var service = Service(new FakeTenantStore());
        var created = new List<Tenant>();
        for (var i = 0; i < 3; i++)
            created.Add((await service.CreateAsync(new TenantInput($"tenant{i}", "Tenant", SignUpMode.Closed), Cancellation)).Value!);
        var ordered = created.OrderBy(tenant => tenant.Id).Select(tenant => tenant.Id).ToList();

        var first = await service.ListPageAsync(cursor: null, limit: 2, Cancellation);
        var second = await service.ListPageAsync(first.Next, limit: 2, Cancellation);

        Assert.Equal(ordered[..2], first.Items.Select(tenant => tenant.Id));
        Assert.Equal(ordered[1], first.Next);
        Assert.Equal(ordered[2..], second.Items.Select(tenant => tenant.Id));
        Assert.Null(second.Next);
    }

    [Fact]
    public async Task The_system_tenant_is_created_once()
    {
        var service = Service(new FakeTenantStore());

        var first = await service.EnsureSystemTenantAsync(Cancellation);
        var second = await service.EnsureSystemTenantAsync(Cancellation);

        Assert.Equal(first.Id, second.Id);
        Assert.True(first.IsSystem);
    }

    [Theory]
    [InlineData("/acme/connect/token", "acme", "/connect/token")]
    [InlineData("/acme/", "acme", "/")]
    [InlineData("/acme", "acme", "")]
    public void The_first_segment_is_the_slug_and_the_rest_the_path(string path, string slug, string remainder)
    {
        Assert.Equal(slug, TenantResolutionMiddleware.FirstSegment(new PathString(path), out var rest));
        Assert.Equal(remainder, rest.Value ?? string.Empty);
    }

    [Theory]
    [InlineData("")]
    [InlineData("/")]
    public void A_path_without_a_segment_has_no_slug(string path) =>
        Assert.Null(TenantResolutionMiddleware.FirstSegment(new PathString(path), out _));

    [Fact]
    public async Task Undefined_sign_up_modes_and_statuses_are_refused()
    {
        var service = Service(new FakeTenantStore());
        var created = await service.CreateAsync(new TenantInput("acme", "Acme", (SignUpMode)7), Cancellation);
        Assert.Equal(["Unknown sign-up mode."], created.Errors);

        var tenant = (await service.CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed), Cancellation)).Value!;
        var updated = await service.UpdateAsync(tenant.Id, new TenantUpdate("Acme", SignUpMode.Closed, (TenantStatus)7, Theme: null), Cancellation);
        Assert.Equal(["Unknown status."], updated.Errors);
    }

    [Theory]
    [InlineData("/")]
    [InlineData("/auth/callback")]
    [InlineData("/connect/github")]
    [InlineData("/.well-known/openid-configuration")]
    [InlineData("/T/acme/connect/token")]
    [InlineData("/tenants/acme")]
    public async Task Requests_outside_t_pass_through_untouched(string path)
    {
        var (context, tenantContext) = CreateRequest(path);
        var reached = false;

        await new TenantResolutionMiddleware(_ => { reached = true; return Task.CompletedTask; })
            .InvokeAsync(context, AcmeStore(), tenantContext);

        Assert.True(reached);
        Assert.Null(tenantContext.Current);
        Assert.Equal(path, context.Request.Path.Value);
    }

    [Fact]
    public async Task A_tenant_s_path_moves_into_the_path_base_for_the_rest_of_the_request()
    {
        var (context, tenantContext) = CreateRequest("/t/acme/connect/token", pathBase: "/idp");
        (string? PathBase, string? Path, string? Issuer) seen = default;

        await new TenantResolutionMiddleware(http =>
        {
            seen = (http.Request.PathBase.Value, http.Request.Path.Value, TenantPaths.Issuer(http.Request, "other"));
            return Task.CompletedTask;
        }).InvokeAsync(context, AcmeStore(), tenantContext);

        Assert.Equal(("/idp/t/acme", "/connect/token", "https://localhost/idp/t/other"), seen);
        Assert.Equal("acme", tenantContext.Current?.Slug);
        Assert.Equal(("/idp", "/t/acme/connect/token"), (context.Request.PathBase.Value, context.Request.Path.Value));
    }

    [Theory]
    [InlineData("https://id.example.com", "https://id.example.com/t/acme")]
    [InlineData("https://id.example.com/", "https://id.example.com/t/acme")]
    [InlineData("https://example.com/idp/", "https://example.com/idp/t/acme")]
    public void Emailed_links_use_the_public_origin_whatever_the_request_s_host(string origin, string expected)
    {
        var (context, _) = CreateRequest("/t/acme/api/admin/v1/users");
        context.Request.Host = new HostString("attacker.example");

        Assert.Equal(expected, TenantPaths.PublicRoot(context.Request, "acme", new Uri(origin)));
    }

    [Fact]
    public void Without_a_public_origin_links_use_the_request_s_address() =>
        Assert.Equal("https://localhost/t/acme", TenantPaths.PublicRoot(CreateRequest("/").Context.Request, "acme", publicOrigin: null));

    [Theory]
    [InlineData("/t/acme")]
    [InlineData("/t/acme/")]
    [InlineData("/t/acme/api/orders")]
    [InlineData("/t/unknown/connect/token")]
    [InlineData("/t/suspended/connect/token")]
    public async Task Other_paths_under_t_are_not_found(string path)
    {
        var (context, tenantContext) = CreateRequest(path);
        var reached = false;

        await new TenantResolutionMiddleware(_ => { reached = true; return Task.CompletedTask; })
            .InvokeAsync(context, AcmeStore(), tenantContext);

        Assert.False(reached);
        Assert.Equal(StatusCodes.Status404NotFound, context.Response.StatusCode);
    }

    [Fact]
    public async Task The_middleware_refuses_to_run_after_authentication()
    {
        var (context, tenantContext) = CreateRequest("/t/acme/connect/token");
        context.Features.Set<IAuthenticationFeature>(new AuthenticationFeature());

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            new TenantResolutionMiddleware(_ => Task.CompletedTask).InvokeAsync(context, AcmeStore(), tenantContext));
    }

    private static (DefaultHttpContext Context, TenantContext TenantContext) CreateRequest(string path, string pathBase = "")
    {
        var context = new DefaultHttpContext();
        context.Request.Scheme = "https";
        context.Request.Host = new HostString("localhost");
        context.Request.PathBase = new PathString(pathBase);
        context.Request.Path = new PathString(path);
        return (context, new TenantContext());
    }

    [Fact]
    public async Task Tenants_are_created_and_changed_only_in_the_operators_tenant()
    {
        var acme = new TenantContext();
        acme.Use(new CurrentTenant(Guid.NewGuid(), "acme", "Acme", SignUpMode.Closed));

        foreach (var context in new[] { new TenantContext(), acme })
        {
            var service = new TenantService(new FakeTenantStore(), context, new ThemeCatalog([]), new FakeAudit().Service, TimeProvider.System);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                service.CreateAsync(new TenantInput("other", "Other", SignUpMode.Closed), Cancellation));
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                service.UpdateAsync(Guid.NewGuid(), new TenantUpdate("Other", SignUpMode.Closed, TenantStatus.Active, Theme: null), Cancellation));
        }
    }

    [Fact]
    public async Task Creating_and_changing_a_tenant_is_recorded()
    {
        var audit = new FakeAudit();
        var service = Service(new FakeTenantStore(), audit);

        var created = await service.CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed), Cancellation);
        await service.UpdateAsync(created.Value!.Id, new TenantUpdate("Acme", SignUpMode.Closed, TenantStatus.Suspended, Theme: null), Cancellation);

        Assert.Collection(
            audit.Events,
            e => Assert.Equal((AuditActions.TenantCreated, AuditSubjectTypes.Tenant, created.Value.Id.ToString()), (e.Action, e.SubjectType, e.SubjectId)),
            e =>
            {
                Assert.Equal((AuditActions.TenantUpdated, created.Value.Id.ToString()), (e.Action, e.SubjectId));
                Assert.Equal("suspended", AuditService.DataOf(e)["status"]);
            });
    }

    // Themes (ADR-0037)

    [Fact]
    public async Task A_tenant_takes_only_a_theme_the_server_has()
    {
        var service = Service(new FakeTenantStore(), themes: ["harbor"]);

        var unknown = await service.CreateAsync(new TenantInput("other", "Other", SignUpMode.Closed, "forest"), Cancellation);
        var created = await service.CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed, "harbor"), Cancellation);
        var id = created.Value!.Id;
        var changed = await service.UpdateAsync(id, new TenantUpdate("Acme", SignUpMode.Closed, TenantStatus.Active, "Harbor"), Cancellation);

        Assert.Contains("no theme with this name", Assert.Single(unknown.Errors));
        Assert.Contains("no theme with this name", Assert.Single(changed.Errors));
        Assert.Equal("harbor", (await service.FindAsync(id, Cancellation))!.Theme);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData(" ")]
    public async Task An_empty_theme_is_none(string? none)
    {
        var service = Service(new FakeTenantStore(), themes: ["harbor"]);
        var id = (await service.CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed, "harbor"), Cancellation)).Value!.Id;

        var result = await service.UpdateAsync(id, new TenantUpdate("Acme", SignUpMode.Closed, TenantStatus.Active, none), Cancellation);

        Assert.True(result.Succeeded);
        Assert.Null((await service.FindAsync(id, Cancellation))!.Theme);
    }

    [Fact]
    public async Task A_theme_that_is_gone_holds_up_no_other_change_and_can_t_be_picked_again()
    {
        var store = new FakeTenantStore();
        var id = (await Service(store, themes: ["harbor"]).CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed, "harbor"), Cancellation)).Value!.Id;
        var service = Service(store, themes: ["forest"]);

        var renamed = await service.UpdateAsync(id, new TenantUpdate("Acme Corp", SignUpMode.Closed, TenantStatus.Active, "harbor"), Cancellation);
        var tenant = (await service.FindAsync(id, Cancellation))!;
        var kept = (tenant.DisplayName, tenant.Theme);
        var moved = await service.UpdateAsync(id, new TenantUpdate("Acme Corp", SignUpMode.Closed, TenantStatus.Active, "forest"), Cancellation);
        var back = await service.UpdateAsync(id, new TenantUpdate("Acme Corp", SignUpMode.Closed, TenantStatus.Active, "harbor"), Cancellation);

        Assert.True(renamed.Succeeded);
        Assert.Equal(("Acme Corp", "harbor"), kept);
        Assert.True(moved.Succeeded);
        Assert.False(back.Succeeded);
        Assert.Equal("forest", (await service.FindAsync(id, Cancellation))!.Theme);
    }

    [Fact]
    public async Task A_tenant_s_theme_is_recorded_with_its_changes()
    {
        var audit = new FakeAudit();
        var service = Service(new FakeTenantStore(), audit, themes: ["harbor"]);
        var id = (await service.CreateAsync(new TenantInput("acme", "Acme", SignUpMode.Closed), Cancellation)).Value!.Id;

        await service.UpdateAsync(id, new TenantUpdate("Acme", SignUpMode.Closed, TenantStatus.Active, "harbor"), Cancellation);
        await service.UpdateAsync(id, new TenantUpdate("Acme", SignUpMode.Closed, TenantStatus.Active, null), Cancellation);
        await service.UpdateAsync(id, new TenantUpdate("Acme Corp", SignUpMode.Closed, TenantStatus.Active, null), Cancellation);

        Assert.Equal("harbor", AuditService.DataOf(audit.Events[1])["theme"]);
        Assert.Equal("", AuditService.DataOf(audit.Events[2])["theme"]);
        Assert.False(AuditService.DataOf(audit.Events[3]).ContainsKey("theme"));
    }

    // In the operators' tenant, as the console's tenant pages are.
    private static TenantService Service(FakeTenantStore store, FakeAudit? audit = null, IReadOnlyList<string>? themes = null)
    {
        var context = new TenantContext();
        context.Use(new CurrentTenant(Guid.NewGuid(), Tenant.SystemSlug, "Operators", SignUpMode.Closed));
        return new TenantService(store, context, new ThemeCatalog([.. (themes ?? []).Select(name => new Theme(name, new ThemeColors()))]), (audit ?? new FakeAudit()).Service, TimeProvider.System);
    }

    private static FakeTenantStore AcmeStore()
    {
        var store = new FakeTenantStore();
        store.AddAsync(new Tenant { Slug = "acme", DisplayName = "Acme" }).GetAwaiter().GetResult();
        store.AddAsync(new Tenant { Slug = "suspended", DisplayName = "Suspended", Status = TenantStatus.Suspended }).GetAwaiter().GetResult();
        return store;
    }

    private sealed class FakeTenantStore : ITenantStore
    {
        private readonly List<Tenant> _tenants = [];

        public Task<Tenant?> FindBySlugAsync(string slug, CancellationToken cancellationToken = default) =>
            Task.FromResult(_tenants.SingleOrDefault(tenant => tenant.Slug == slug));

        public Task<Tenant?> FindAsync(Guid id, CancellationToken cancellationToken = default) =>
            Task.FromResult(_tenants.SingleOrDefault(tenant => tenant.Id == id));

        public Task<IReadOnlyList<Tenant>> ListAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<Tenant>>(_tenants);

        public Task<IReadOnlyList<Tenant>> ListPageAsync(Guid? after, int count, CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<Tenant>>(
                [.. _tenants.Where(tenant => after is null || tenant.Id.CompareTo(after.Value) > 0).OrderBy(tenant => tenant.Id).Take(count)]);

        public Task AddAsync(Tenant tenant, CancellationToken cancellationToken = default)
        {
            _tenants.Add(tenant);
            return Task.CompletedTask;
        }

        public Task UpdateAsync(Tenant tenant, CancellationToken cancellationToken = default) => Task.CompletedTask;

        public Task ChangeSettingsAsync(Guid id, Func<Tenant, bool> change, CancellationToken cancellationToken = default) => throw new NotSupportedException();
    }
}
