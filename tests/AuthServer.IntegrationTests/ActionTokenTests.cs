using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Users;
using AuthServer.EntityFrameworkCore;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.IntegrationTests;

/// <summary>Emailed links carry stored, single-use tokens (ADR-0003). Opening one shows it; only the page's POST uses it.</summary>
public sealed class ActionTokenTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Opening_a_link_changes_nothing_and_keeps_the_page_out_of_caches_and_referers()
    {
        var (user, secret) = await IssueEmailVerificationAsync();
        using var browser = factory.CreateBrowser();

        var response = await browser.GetAsync(LinkFor(secret));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains($"Confirm that <strong>{user.Email}</strong> is your email address.", await ReadAsync(response));
        Assert.True(response.Headers.CacheControl?.NoStore);
        Assert.Equal("no-referrer", Assert.Single(response.Headers.GetValues("Referrer-Policy")));
        Assert.False(await EmailConfirmedAsync(user));
    }

    [Fact]
    public async Task A_link_works_once()
    {
        var (user, secret) = await IssueEmailVerificationAsync();
        using var browser = factory.CreateBrowser();

        var first = await UseAsync(browser, secret);
        var second = await UseAsync(browser, secret);

        Assert.Contains("Email confirmed", await ReadAsync(first));
        Assert.True(await EmailConfirmedAsync(user));
        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(second));
    }

    [Fact]
    public async Task Of_simultaneous_uses_of_a_link_only_one_succeeds()
    {
        var (_, secret) = await IssueEmailVerificationAsync();

        var results = await Task.WhenAll(Enumerable.Range(0, 8).Select(_ =>
            factory.UseAsync<ActionTokenService, AdminResult<ActionToken>>(factory.Tenant, tokens =>
                tokens.UseAsync(secret, cancellationToken: Cancellation))));

        // The others are refused at the link itself, not later by the user row's concurrency check.
        Assert.Single(results, result => result.Succeeded);
        Assert.All(results.Where(result => !result.Succeeded), result => Assert.Equal([ActionTokenService.InvalidLink], result.Errors));
    }

    [Fact]
    public async Task An_expired_link_is_refused()
    {
        var (user, secret) = await IssueEmailVerificationAsync();
        await factory.UseAsync<AuthServerDbContext, int>(factory.Tenant, db => db.ActionTokens
            .Where(token => token.UserId == user.Id)
            .ExecuteUpdateAsync(set => set.SetProperty(token => token.ExpiresAt, DateTimeOffset.UtcNow.AddSeconds(-1)), Cancellation));
        using var browser = factory.CreateBrowser();

        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await browser.GetAsync(LinkFor(secret))));
        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await UseAsync(browser, secret)));
        Assert.False(await EmailConfirmedAsync(user));
    }

    [Fact]
    public async Task A_new_link_voids_the_earlier_one()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        var earlier = await IssueEmailVerificationAsync(user);
        var newer = await IssueEmailVerificationAsync(user);
        using var browser = factory.CreateBrowser();

        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await UseAsync(browser, earlier)));
        Assert.False(await EmailConfirmedAsync(user));
        Assert.Contains("Email confirmed", await ReadAsync(await UseAsync(browser, newer)));
    }

    [Fact]
    public async Task Only_the_hash_of_a_link_s_secret_is_stored()
    {
        var (user, secret) = await IssueEmailVerificationAsync();

        var stored = await factory.UseAsync<AuthServerDbContext, ActionToken>(factory.Tenant, db =>
            db.ActionTokens.AsNoTracking().SingleAsync(token => token.UserId == user.Id, Cancellation));

        Assert.Equal(SHA256.HashData(Base64Url.DecodeFromChars(secret)), stored.TokenHash);
        Assert.Equal(ActionPurpose.EmailVerification, stored.Purpose);
        Assert.Equal([UserActions.VerifyEmail], stored.Actions);
        Assert.Null(stored.UsedAt);
    }

    [Fact]
    public async Task A_password_change_voids_the_link()
    {
        // As would an email change or signing out everywhere: each one changes the security stamp.
        var (user, secret) = await IssueEmailVerificationAsync();
        var changed = await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
            await users.ChangePasswordAsync((await users.FindByIdAsync(user.Id.ToString()))!, TestData.Password, "Changed-Passw0rd"));
        Assert.True(changed.Succeeded);
        using var browser = factory.CreateBrowser();

        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await browser.GetAsync(LinkFor(secret))));
        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await UseAsync(browser, secret)));
        Assert.False(await EmailConfirmedAsync(user));
    }

    [Fact]
    public async Task A_disabled_user_s_link_doesn_t_work_even_with_an_unchanged_stamp()
    {
        // Disabling through UserAdminService also changes the stamp; this holds without it.
        var (user, secret) = await IssueEmailVerificationAsync();
        var disabled = await factory.UseAsync<UserManager<User>, IdentityResult>(factory.Tenant, async users =>
        {
            var stored = (await users.FindByIdAsync(user.Id.ToString()))!;
            stored.DisabledAt = DateTimeOffset.UtcNow;
            return await users.UpdateAsync(stored);
        });
        Assert.True(disabled.Succeeded);
        using var browser = factory.CreateBrowser();

        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await browser.GetAsync(LinkFor(secret))));
        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await UseAsync(browser, secret)));
        Assert.False(await EmailConfirmedAsync(user));
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-token")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // Well formed, but never issued.
    public async Task Missing_malformed_and_unknown_links_get_the_same_answer(string secret)
    {
        using var browser = factory.CreateBrowser();

        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await browser.GetAsync(LinkFor(secret))));
        Assert.Contains(ActionTokenService.InvalidLink, await ReadAsync(await UseAsync(browser, secret)));
    }

    private async Task<(User User, string Secret)> IssueEmailVerificationAsync()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        return (user, await IssueEmailVerificationAsync(user));
    }

    private Task<string> IssueEmailVerificationAsync(User user) =>
        factory.UseAsync<ActionTokenService, string>(factory.Tenant, tokens =>
            tokens.IssueAsync(user, ActionPurpose.EmailVerification, cancellationToken: Cancellation));

    private Task<bool> EmailConfirmedAsync(User user) =>
        factory.UseAsync<UserManager<User>, bool>(factory.Tenant, async users =>
            (await users.FindByIdAsync(user.Id.ToString()))!.EmailConfirmed);

    private string LinkFor(string secret) => factory.Tenant.Url($"Auth/Account/Action?token={Uri.EscapeDataString(secret)}");

    /// <summary>
    /// What the link page's button does: posts the secret in the body to the bare page. The antiforgery token comes from the sign-in
    /// page, since a link that can't be used shows no form.
    /// </summary>
    private Task<HttpResponseMessage> UseAsync(TestBrowser browser, string secret) =>
        browser.PostWithTokenFromAsync(factory.Tenant.Url("Auth/Account/Login"), factory.Tenant.Url("Auth/Account/Action"), ("Token", secret));

    private static Task<string> ReadAsync(HttpResponseMessage response) => response.Content.ReadAsStringAsync(Cancellation);
}
