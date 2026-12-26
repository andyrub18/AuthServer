using System.Linq.Expressions;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using OpenIddict.Abstractions;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>A tenant, and its URLs on the test server.</summary>
public sealed record TestTenant(Guid Id, string Slug)
{
    /// <summary>The path of <paramref name="path"/> inside the tenant: "connect/token" gives "/t/{slug}/connect/token".</summary>
    public string Url(string path) => $"/t/{Slug}/{path.TrimStart('/')}";
}

public static partial class TestData
{
    // A phrase with no digit and no capital letter (ADR-0024).
    public const string Password = "a quiet lamp by the river";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public static string Unique(string prefix) => $"{prefix}-{Guid.NewGuid():N}";

    /// <summary>A new tenant, created in the operators' tenant as the console does.</summary>
    public static async Task<TestTenant> CreateTenantAsync(this AuthServerFactory factory, SignUpMode signUp = SignUpMode.Closed)
    {
        var result = await factory.UseAsync<TenantService, AdminResult<Tenant>>(factory.System, tenants =>
            tenants.CreateAsync(new TenantInput($"t{Guid.NewGuid():N}"[..20], "Test tenant", signUp), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return new TestTenant(result.Value!.Id, result.Value.Slug);
    }

    /// <summary>A new tenant that enables <paramref name="languages"/>, with <paramref name="defaultLanguage"/> as its default (ADR-0016).</summary>
    public static async Task<TestTenant> CreateTenantWithLanguagesAsync(this AuthServerFactory factory, string defaultLanguage, params string[] languages)
    {
        var tenant = await factory.CreateTenantAsync();
        await factory.ConfigureTenantAsync(tenant, new TenantSettingsChange(languages, defaultLanguage));
        return tenant;
    }

    /// <summary>Changes a tenant's languages or branding through the service the console and the admin API call.</summary>
    public static async Task ConfigureTenantAsync(this AuthServerFactory factory, TestTenant tenant, TenantSettingsChange change)
    {
        var result = await factory.UseAsync<TenantSettingsService, AdminResult>(tenant, settings => settings.UpdateAsync(change, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    /// <summary>Sets a tenant's logo through the service the console and the admin API call.</summary>
    public static async Task SetLogoAsync(this AuthServerFactory factory, TestTenant tenant, byte[] png)
    {
        var result = await factory.UseAsync<TenantSettingsService, AdminResult>(tenant, settings => settings.SetLogoAsync(Branding.Png, png, Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
    }

    /// <summary>
    /// An image that passes for a PNG: its signature, then <paramref name="length"/> bytes in all, unique to this call. AuthServer
    /// checks the first bytes only, never decodes.
    /// </summary>
    public static byte[] Png(int length = 64)
    {
        var content = new byte[length];
        RandomNumberGenerator.Fill(content);
        ((ReadOnlySpan<byte>)[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]).CopyTo(content);
        return content;
    }

    public static async Task<TestTenant> FindTenantAsync(this AuthServerFactory factory, string slug)
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var tenant = await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindBySlugAsync(slug);
        Assert.NotNull(tenant);
        return new TestTenant(tenant.Id, tenant.Slug);
    }

    public static async Task<User> CreateUserAsync(
        this AuthServerFactory factory, TestTenant tenant, bool emailConfirmed = true, bool isAdministrator = false, string? email = null,
        string? language = null, string firstName = "Ada", string lastName = "Lovelace")
    {
        email ??= $"{Unique("user")}@example.test";
        var user = new User
        {
            UserName = email,
            Email = email,
            EmailConfirmed = emailConfirmed,
            IsAdministrator = isAdministrator,
            FirstName = firstName,
            LastName = lastName,
            Language = language,
            CreatedAt = DateTimeOffset.UtcNow,
        };

        var result = await factory.UseAsync<UserManager<User>, IdentityResult>(tenant, users => users.CreateAsync(user, Password));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors.Select(error => error.Description)));
        return user;
    }

    /// <summary>An API scope with no resources: its API (the audience of its tokens) is its own name.</summary>
    public static async Task<string> CreateApiScopeAsync(this AuthServerFactory factory, TestTenant tenant, string? name = null)
    {
        name ??= Unique("api");
        var result = await factory.UseAsync<ScopeService, AdminResult<string>>(tenant, scopes =>
            scopes.CreateAsync(new ScopeInput(name, "Test API", null, []), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return name;
    }

    public static Task<TestClient> CreateClientAsync(this AuthServerFactory factory, TestTenant tenant, ClientType type, params string[] apiScopes) =>
        factory.CreateClientWithIdAsync(tenant, Unique("client"), type, apiScopes);

    /// <summary>A client with a given id, for tests that register the same id in two tenants.</summary>
    public static async Task<TestClient> CreateClientWithIdAsync(
        this AuthServerFactory factory, TestTenant tenant, string clientId, ClientType type, params string[] apiScopes)
    {
        var redirectUri = $"https://{clientId}.test/callback";
        var postLogoutRedirectUri = $"https://{clientId}.test/signed-out";

        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients => clients.CreateAsync(
            new ClientInput(clientId, "Test client", type, [redirectUri], [postLogoutRedirectUri], apiScopes), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));

        return new TestClient(tenant, clientId, redirectUri, postLogoutRedirectUri, result.Value!.ClientSecret);
    }

    /// <summary>A client with a home URL, which emailed links can send people back to.</summary>
    public static async Task<TestClient> CreateClientWithHomeAsync(this AuthServerFactory factory, TestTenant tenant, string homeUri)
    {
        var clientId = Unique("client");
        var redirectUri = $"https://{clientId}.test/callback";
        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients => clients.CreateAsync(
            new ClientInput(clientId, "Test client", ClientType.Public, [redirectUri], [], [], homeUri), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return new TestClient(tenant, clientId, redirectUri, string.Empty, null);
    }

    /// <summary>A service client: a secret, no redirect URIs, and these scopes (API scopes or the admin API's).</summary>
    public static async Task<TestClient> CreateServiceClientAsync(this AuthServerFactory factory, TestTenant tenant, params string[] scopes)
    {
        var clientId = Unique("service");
        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients => clients.CreateAsync(
            new ClientInput(clientId, "Test service", ClientType.Service, [], [], scopes), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return new TestClient(tenant, clientId, string.Empty, string.Empty, result.Value!.ClientSecret);
    }

    /// <summary>An API client for the API <paramref name="audience"/> (an API scope's name): it introspects tokens issued for it.</summary>
    public static async Task<TestClient> CreateApiClientAsync(this AuthServerFactory factory, TestTenant tenant, string audience)
    {
        var result = await factory.UseAsync<ClientService, AdminResult<CreatedClient>>(tenant, clients => clients.CreateAsync(
            new ClientInput(audience, "Test API", ClientType.Api, [], [], []), Cancellation));
        Assert.True(result.Succeeded, string.Join(" ", result.Errors));
        return new TestClient(tenant, audience, string.Empty, string.Empty, result.Value!.ClientSecret);
    }

    /// <summary>The path of the link in the last email sent to <paramref name="email"/>.</summary>
    public static string LinkSentTo(this AuthServerFactory factory, string email)
    {
        var message = factory.Emails.LastSentTo(email);
        Assert.NotNull(message);
        return LinkIn(message);
    }

    /// <summary>The path of the link in an email: the one URL its text holds (ADR-0016: <c>{{link}}</c> once).</summary>
    public static string LinkIn(EmailMessage message) => Oidc.PathOf(new Uri(UrlIn(message)));

    /// <summary>The whole URL of the link in an email, origin included.</summary>
    public static string UrlIn(EmailMessage message) => Assert.Single(Urls().Matches(message.TextBody)).Value;

    /// <summary>The user's links (action tokens), used or not, read past the services.</summary>
    public static Task<List<ActionToken>> LinksOfAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<AuthServerDbContext, List<ActionToken>>(tenant, db =>
            db.ActionTokens.AsNoTracking().Where(token => token.UserId == userId).OrderBy(token => token.CreatedAt).ToListAsync());

    /// <summary>Waits until <paramref name="condition"/> holds, for what happens after a request answered; fails after 10 seconds.</summary>
    public static async Task EventuallyAsync(Func<Task<bool>> condition)
    {
        var deadline = DateTimeOffset.UtcNow.AddSeconds(10);
        while (!await condition())
        {
            if (DateTimeOffset.UtcNow > deadline)
                Assert.Fail("The condition didn't hold within 10 seconds.");
            await Task.Delay(25, TestContext.Current.CancellationToken);
        }
    }

    /// <summary>The secret in a link's <c>token</c> parameter.</summary>
    public static string SecretOf(string link) =>
        Microsoft.AspNetCore.WebUtilities.QueryHelpers.ParseQuery(new Uri("https://localhost" + link).Query)["token"].ToString();

    /// <summary>The status of each of the user's grants (OpenIddict's authorizations) of <paramref name="type"/>: ad-hoc for sign-ins.</summary>
    public static Task<List<string?>> GrantStatusesAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId, string type) =>
        factory.UseAsync<IOpenIddictAuthorizationManager, List<string?>>(tenant, async authorizations =>
        {
            var statuses = new List<string?>();
            await foreach (var authorization in authorizations.FindBySubjectAsync(userId.ToString(), Cancellation))
            {
                if (await authorizations.GetTypeAsync(authorization, Cancellation) == type)
                    statuses.Add(await authorizations.GetStatusAsync(authorization, Cancellation));
            }

            return statuses;
        });

    /// <summary>The status of each token entry of the user: codes, access and refresh tokens.</summary>
    public static Task<List<string?>> TokenStatusesAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<IOpenIddictTokenManager, List<string?>>(tenant, async tokens =>
        {
            var statuses = new List<string?>();
            await foreach (var token in tokens.FindBySubjectAsync(userId.ToString(), Cancellation))
                statuses.Add(await tokens.GetStatusAsync(token, Cancellation));
            return statuses;
        });

    /// <summary>The audit events of <paramref name="tenant"/> that match <paramref name="filter"/>, in no particular order.</summary>
    public static Task<List<AuditEvent>> AuditEventsAsync(
        this AuthServerFactory factory, TestTenant tenant, Expression<Func<AuditEvent, bool>> filter) =>
        factory.UseAsync<AuthServerDbContext, List<AuditEvent>>(tenant, db => db.AuditEvents.AsNoTracking().Where(filter).ToListAsync(Cancellation));

    /// <summary>The audit events about <paramref name="subject"/> in <paramref name="tenant"/>, in no particular order.</summary>
    public static Task<List<AuditEvent>> AuditEventsAboutAsync(this AuthServerFactory factory, TestTenant tenant, AuditSubject subject) =>
        factory.AuditEventsAsync(tenant, e => e.SubjectType == subject.Type && e.SubjectId == subject.Id);

    /// <summary>Runs <paramref name="action"/> with a service from a fresh scope of the server's container, inside <paramref name="tenant"/>.</summary>
    public static async Task<TResult> UseAsync<TService, TResult>(this AuthServerFactory factory, TestTenant tenant, Func<TService, Task<TResult>> action)
        where TService : notnull
    {
        await using var scope = factory.Services.CreateAsyncScope();
        var stored = await scope.ServiceProvider.GetRequiredService<ITenantStore>().FindAsync(tenant.Id);
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(stored!));
        return await action(scope.ServiceProvider.GetRequiredService<TService>());
    }

    [GeneratedRegex(@"https?://[^\s<>""]+")]
    private static partial Regex Urls();
}
