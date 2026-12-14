using System.Net;
using System.Text.Json;
using AuthServer.Core.Clients;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.IntegrationTests;

/// <summary>
/// A client set by hand to external consent signs a user in only while a permanent authorization records the user's consent, and its
/// grants end when that consent is withdrawn. Sessions ending doesn't withdraw it (ADR-0005).
/// </summary>
public sealed class ExternalConsentTests(AuthServerFactory factory)
{
    private const string Scope = "openid offline_access";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Without_recorded_consent_an_external_consent_client_gets_no_code()
    {
        var client = await ClientWithConsentTypeAsync(ConsentTypes.External);
        var user = await factory.CreateUserAsync(factory.Tenant);

        var parameters = await AuthorizeAsync(client, user);

        Assert.Equal(Errors.ConsentRequired, parameters["error"].ToString());
    }

    [Fact]
    public async Task With_recorded_consent_an_external_consent_client_gets_a_code()
    {
        var client = await ClientWithConsentTypeAsync(ConsentTypes.External);
        var user = await factory.CreateUserAsync(factory.Tenant);
        await RecordConsentAsync(client, user);

        var parameters = await AuthorizeAsync(client, user);

        Assert.False(string.IsNullOrEmpty(parameters["code"]));
    }

    [Theory]
    [InlineData(ConsentTypes.Explicit)]
    [InlineData(ConsentTypes.Systematic)]
    public async Task Interactive_consent_types_get_no_code(string consentType)
    {
        var client = await ClientWithConsentTypeAsync(consentType);
        var user = await factory.CreateUserAsync(factory.Tenant);
        await RecordConsentAsync(client, user);

        var parameters = await AuthorizeAsync(client, user);

        Assert.Equal(Errors.ConsentRequired, parameters["error"].ToString());
    }

    [Fact]
    public async Task Withdrawing_consent_ends_the_client_s_grants()
    {
        var client = await ClientWithConsentTypeAsync(ConsentTypes.External);
        var user = await factory.CreateUserAsync(factory.Tenant);
        var consent = await RecordConsentAsync(client, user);
        using var browser = factory.CreateBrowser();
        var pkce = Pkce.Create();
        var code = await Oidc.SignInAndGetCodeAsync(browser, client, Scope, pkce, user.Email!, TestData.Password);
        var tokens = await Oidc.RedeemCodeAsync(browser.Http, client, code, pkce);

        await factory.UseAsync<IOpenIddictAuthorizationManager, bool>(factory.Tenant, async authorizations =>
            await authorizations.TryRevokeAsync((await authorizations.FindByIdAsync(consent, Cancellation))!, Cancellation));

        using var refresh = await Oidc.PostTokenRequestAsync(browser.Http, client, ("grant_type", "refresh_token"), ("refresh_token", tokens.RefreshToken!));
        using var document = JsonDocument.Parse(await refresh.Content.ReadAsStringAsync(Cancellation));
        Assert.Equal(Errors.InvalidGrant, document.RootElement.GetProperty("error").GetString());
    }

    [Fact]
    public async Task Signing_out_everywhere_keeps_the_user_s_consent()
    {
        var client = await ClientWithConsentTypeAsync(ConsentTypes.External);
        var user = await factory.CreateUserAsync(factory.Tenant);
        await RecordConsentAsync(client, user);
        using (var browser = factory.CreateBrowser())
        {
            await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
            var signOut = await browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth"), $"{factory.Tenant.Url("Auth")}?handler=SignOutEverywhere");
            Assert.Equal(HttpStatusCode.Redirect, signOut.StatusCode);
        }

        Assert.Equal(Statuses.Valid, Assert.Single(await factory.GrantStatusesAsync(factory.Tenant, user.Id, AuthorizationTypes.Permanent)));
        Assert.False(string.IsNullOrEmpty((await AuthorizeAsync(client, user))["code"]));
    }

    /// <summary>A sign-in client whose consent type was changed by hand, as an embedding app might.</summary>
    private async Task<TestClient> ClientWithConsentTypeAsync(string consentType)
    {
        var client = await factory.CreateClientAsync(factory.Tenant, ClientType.Public);
        await factory.UseAsync<IOpenIddictApplicationManager, bool>(factory.Tenant, async applications =>
        {
            var application = (await applications.FindByClientIdAsync(client.ClientId, Cancellation))!;
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, Cancellation);
            descriptor.ConsentType = consentType;
            await applications.UpdateAsync(application, descriptor, Cancellation);
            return true;
        });
        return client;
    }

    /// <summary>Records the user's consent to the client's scopes as a permanent authorization, as something outside sign-in would.</summary>
    private Task<string> RecordConsentAsync(TestClient client, User user) =>
        factory.UseAsync<IServiceProvider, string>(factory.Tenant, async services =>
        {
            var applications = services.GetRequiredService<IOpenIddictApplicationManager>();
            var authorizations = services.GetRequiredService<IOpenIddictAuthorizationManager>();
            var application = (await applications.FindByClientIdAsync(client.ClientId, Cancellation))!;
            var descriptor = new OpenIddictAuthorizationDescriptor
            {
                ApplicationId = await applications.GetIdAsync(application, Cancellation),
                CreationDate = TimeProvider.System.GetUtcNow(),
                Status = Statuses.Valid,
                Subject = user.Id.ToString(),
                Type = AuthorizationTypes.Permanent,
            };
            descriptor.Scopes.UnionWith(Scope.Split(' '));
            var authorization = await authorizations.CreateAsync(descriptor, Cancellation);
            return (await authorizations.GetIdAsync(authorization, Cancellation))!;
        });

    /// <summary>Signs the user in on a fresh browser through the client's authorization request, and returns what the client got back.</summary>
    private async Task<Dictionary<string, StringValues>> AuthorizeAsync(TestClient client, User user)
    {
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(factory.Tenant, user.Email!, TestData.Password);
        var response = await browser.GetAsync(Oidc.AuthorizeUrl(client, Scope, Pkce.Create()));
        return Oidc.RedirectParameters(response, client);
    }
}
