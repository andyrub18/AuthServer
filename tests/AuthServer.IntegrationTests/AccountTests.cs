using System.Net;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;

namespace AuthServer.IntegrationTests;

public sealed class AccountTests(AuthServerFactory factory)
{
    private string LoginUrl => factory.Tenant.Url("Auth/Account/Login");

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

        // The common answer: a locked account's own would tell that the address has one (ADR-0023).
        Assert.Equal(HttpStatusCode.OK, withRightPassword.StatusCode);
        Assert.Contains("Invalid email or password.", await ReadAsync(withRightPassword));
        await AssertLockedOutAsync(user);
    }

    [Fact]
    public async Task Repeated_wrong_passwords_lock_an_unconfirmed_account()
    {
        var user = await factory.CreateUserAsync(factory.Tenant, emailConfirmed: false);
        using var browser = factory.CreateBrowser();

        // The fifth locks the account, as for any account.
        for (var attempt = 0; attempt < 5; attempt++)
            Assert.Contains("Invalid email or password.", await ReadAsync(await SignInAsync(browser, user.Email!, "Wrong-Passw0rd")));
        await AssertLockedOutAsync(user);

        // The right password, while the account is locked, doesn't say the address needs confirming.
        var withRightPassword = await ReadAsync(await SignInAsync(browser, user.Email!, TestData.Password));

        Assert.Contains("Invalid email or password.", withRightPassword);
        Assert.DoesNotContain("Confirm your email address", withRightPassword);
    }

    private async Task AssertLockedOutAsync(User user) =>
        Assert.True((await factory.StoredUserAsync(factory.Tenant, user.Id))!.LockoutEnd > TimeProvider.System.GetUtcNow());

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
