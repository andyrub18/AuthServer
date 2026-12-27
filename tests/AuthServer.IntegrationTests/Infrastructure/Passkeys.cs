using System.Net;
using System.Text.RegularExpressions;
using AuthServer.Core.Users;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>What a page asks a passkey: the options its script reads, and the protected challenge its form posts back.</summary>
public sealed record PasskeyQuestion(string Options, string Challenge);

/// <summary>Passkeys (ADR-0026) for tests: a <see cref="SoftPasskey"/> does what the browser and the phone do.</summary>
public static partial class Passkeys
{
    /// <summary>The page's text for every passkey the sign-in page refuses.</summary>
    public const string Refused = "This passkey can&#x27;t be used here. Try again, or use your password.";

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Gives the user a passkey, through the service the account page calls: it sends its email and records its event.</summary>
    public static async Task<SoftPasskey> AddPasskeyAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId, string name = "Work laptop")
    {
        var passkey = new SoftPasskey { UserId = userId };
        var added = await factory.UseAsync<IServiceProvider, PasskeyAddition>(tenant, async services =>
            await services.GetRequiredService<PasskeyService>().AddAsync(
                (await services.GetRequiredService<UserManager<User>>().FindByIdAsync(userId.ToString()))!, passkey.ToStore(), name));
        Assert.Equal(PasskeyAddition.Added, added);
        return passkey;
    }

    public static Task<IReadOnlyList<PasskeySummary>> PasskeysOfAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<IServiceProvider, IReadOnlyList<PasskeySummary>>(tenant, services =>
            services.GetRequiredService<IPasskeyStore>().ListAsync(userId, Cancellation));

    /// <summary>Disables the user, as an administrator does.</summary>
    public static Task<bool> DisableAsync(this AuthServerFactory factory, TestTenant tenant, Guid userId) =>
        factory.UseAsync<UserAdminService, bool>(tenant, async admin =>
        {
            await admin.DisableAsync((await admin.FindAsync(userId))!, Cancellation);
            return true;
        });

    /// <summary>What a page asks: the sign-in page's, the second step's or the page that adds one.</summary>
    public static PasskeyQuestion QuestionOn(string page)
    {
        var options = Options().Match(page);
        var challenge = Challenge().Match(page);
        Assert.True(options.Success && challenge.Success, "The page asks for no passkey.");
        return new PasskeyQuestion(WebUtility.HtmlDecode(options.Groups[1].Value), WebUtility.HtmlDecode(challenge.Groups[1].Value));
    }

    public static bool AsksForPasskey(string page) => Options().IsMatch(page);

    /// <summary>Loads the page at <paramref name="url"/> and reads what it asks.</summary>
    public static async Task<PasskeyQuestion> AskedForPasskeyAsync(this TestBrowser browser, string url) =>
        QuestionOn(await browser.Http.GetStringAsync(url, Cancellation));

    /// <summary>Signs in from the sign-in page with a passkey alone.</summary>
    public static async Task<HttpResponseMessage> UsePasskeyAsync(this TestBrowser browser, TestTenant tenant, SoftPasskey passkey, bool rememberMe = false)
    {
        var question = await browser.AskedForPasskeyAsync(tenant.Url("Auth/Account/Login"));
        return await browser.PostPasskeyAsync(tenant, passkey.Sign(question.Options), question.Challenge, rememberMe);
    }

    /// <summary>Posts an answer from the sign-in page, right or not.</summary>
    public static Task<HttpResponseMessage> PostPasskeyAsync(
        this TestBrowser browser, TestTenant tenant, string answer, string challenge, bool rememberMe = false) =>
        browser.PostWithTokenFromAsync(tenant.Url("Auth/Account/Login"), tenant.Url("Auth/Account/Login?handler=Passkey"),
            ("PasskeyAnswer", answer), ("PasskeyChallenge", challenge), ("RememberMe", rememberMe ? "true" : "false"));

    /// <summary>The second step, once the password was typed: a passkey instead of a code.</summary>
    public static async Task<HttpResponseMessage> UsePasskeyAfterPasswordAsync(this TestBrowser browser, TestTenant tenant, SoftPasskey passkey)
    {
        var page = tenant.Url("Auth/Account/LoginCode");
        var question = await browser.AskedForPasskeyAsync(page);
        return await browser.PostWithTokenFromAsync(page, $"{page}?handler=Passkey",
            ("PasskeyAnswer", passkey.Sign(question.Options)), ("PasskeyChallenge", question.Challenge));
    }

    [GeneratedRegex("data-passkey-options=\"([^\"]+)\"")]
    private static partial Regex Options();

    [GeneratedRegex("name=\"PasskeyChallenge\" value=\"([^\"]+)\"")]
    private static partial Regex Challenge();
}
