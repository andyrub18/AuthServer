using System.Net;
using AuthServer.IntegrationTests.Infrastructure;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.IntegrationTests;

public sealed class AccountTests(AuthServerFactory factory)
{
    private string LoginUrl => factory.Tenant.Url("Auth/Account/Login");

    [Fact]
    public async Task Registration_requires_a_confirmed_email_before_signing_in()
    {
        using var browser = factory.CreateBrowser();
        var email = $"{TestData.Unique("new")}@example.test";

        var registered = await browser.SubmitFormAsync(factory.Tenant.Url("Auth/Account/Register"),
            ("Input.FirstName", "Grace"), ("Input.LastName", "Hopper"), ("Input.Email", email), ("Input.Password", TestData.Password));
        Assert.Contains("Check your email", await ReadAsync(registered));

        var beforeConfirming = await SignInAsync(browser, email, TestData.Password);
        Assert.Equal(HttpStatusCode.OK, beforeConfirming.StatusCode);
        Assert.Contains("Confirm your email address", await ReadAsync(beforeConfirming));

        var link = factory.Emails.LastSentTo(email)?.TextBody.Split(Environment.NewLine)[^1];
        Assert.NotNull(link);
        var opened = await browser.GetAsync(Oidc.PathOf(new Uri(link)));
        Assert.Contains("Confirm that", await ReadAsync(opened));
        var stillUnconfirmed = await SignInAsync(browser, email, TestData.Password);
        Assert.Contains("Confirm your email address", await ReadAsync(stillUnconfirmed));

        // The page's button posts the link's secret in the body, to the page without it.
        var secret = QueryHelpers.ParseQuery(new Uri(link).Query)["token"].ToString();
        var confirmed = await browser.PostWithTokenFromAsync(Oidc.PathOf(new Uri(link)), factory.Tenant.Url("Auth/Account/Action"), ("Token", secret));
        Assert.Contains("Email confirmed", await ReadAsync(confirmed));

        var afterConfirming = await SignInAsync(browser, email, TestData.Password);
        Assert.Equal(HttpStatusCode.Redirect, afterConfirming.StatusCode);
    }

    [Fact]
    public async Task Unknown_emails_and_wrong_passwords_get_the_same_answer()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var wrongPassword = await ReadAsync(await SignInAsync(browser, user.Email!, "Wrong-Passw0rd"));
        var unknownEmail = await ReadAsync(await SignInAsync(browser, "nobody@example.test", "Wrong-Passw0rd"));

        Assert.Contains("Invalid email or password.", wrongPassword);
        Assert.Contains("Invalid email or password.", unknownEmail);
    }

    [Fact]
    public async Task Repeated_wrong_passwords_lock_the_account()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        for (var attempt = 0; attempt < 5; attempt++)
            await SignInAsync(browser, user.Email!, "Wrong-Passw0rd");

        var withRightPassword = await SignInAsync(browser, user.Email!, TestData.Password);

        Assert.Equal(HttpStatusCode.OK, withRightPassword.StatusCode);
        Assert.Contains("Too many failed attempts", await ReadAsync(withRightPassword));
    }

    [Fact]
    public async Task Repeated_wrong_passwords_lock_an_unconfirmed_account()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();

        for (var attempt = 0; attempt < 4; attempt++)
            Assert.Contains("Invalid email or password.", await ReadAsync(await SignInAsync(browser, user.Email!, "Wrong-Passw0rd")));
        // The fifth locks the account, as for any account.
        Assert.Contains("Too many failed attempts", await ReadAsync(await SignInAsync(browser, user.Email!, "Wrong-Passw0rd")));

        // The right password, while the account is locked, doesn't say the address needs confirming.
        var withRightPassword = await ReadAsync(await SignInAsync(browser, user.Email!, TestData.Password));

        Assert.Contains("Too many failed attempts", withRightPassword);
        Assert.DoesNotContain("Confirm your email address", withRightPassword);
    }

    [Fact]
    public async Task The_right_password_resets_an_unconfirmed_accounts_failed_attempts()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();

        for (var round = 0; round < 2; round++)
        {
            for (var attempt = 0; attempt < 4; attempt++)
                await SignInAsync(browser, user.Email!, "Wrong-Passw0rd");
            Assert.Contains("Confirm your email address", await ReadAsync(await SignInAsync(browser, user.Email!, TestData.Password)));
        }
    }

    [Fact]
    public async Task Sign_in_never_redirects_outside_the_server()
    {
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        var response = await browser.SubmitFormAsync($"{LoginUrl}?ReturnUrl=https%3A%2F%2Fevil.example%2F",
            ("Input.Email", user.Email!), ("Input.Password", TestData.Password));

        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
        Assert.Equal(factory.Tenant.Url("Auth"), response.Headers.Location!.OriginalString);
    }

    private Task<HttpResponseMessage> SignInAsync(TestBrowser browser, string email, string password) =>
        browser.SubmitFormAsync(LoginUrl, ("Input.Email", email), ("Input.Password", password));

    private static Task<string> ReadAsync(HttpResponseMessage response) =>
        response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
}
