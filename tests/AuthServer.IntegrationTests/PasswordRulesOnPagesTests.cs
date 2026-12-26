using System.Net;
using System.Text;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using AuthServer.IntegrationTests.Infrastructure;
using Npgsql;

namespace AuthServer.IntegrationTests;

/// <summary>
/// ADR-0024 and ADR-0025 where a password is set: both pages say why they refuse one, in the page's language; the tenant's length is its own; the
/// bootstrap administrator follows the same rules. (Each rule: the unit tests. Seed files: <see cref="SeedingTests"/>.)
/// </summary>
public sealed class PasswordRulesOnPagesTests(AuthServerFactory factory)
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("en", "At least 15 characters. A few unrelated words together are easy to remember and hard to guess.",
        "Use at least 15 characters.", "This password is too common, or a common word with digits or symbols around it.", "Your name, your email address or your organization's name isn't a password.",
        "Fill in this field.")]
    [InlineData("fr", "Au moins 15 caractères. Quelques mots sans rapport entre eux sont faciles à retenir et difficiles à deviner.",
        "Utilisez au moins 15 caractères.", "Ce mot de passe est trop courant, ou c'est un mot courant entouré de chiffres ou de symboles.", "Votre nom, votre adresse e-mail ou le nom de votre organisation ne sont pas des mots de passe.",
        "Remplissez ce champ.")]
    [InlineData("ht", "Omwen 15 karaktè. Kèk mo ki pa gen rapò youn ak lòt fasil pou sonje epi difisil pou devine.",
        "Sèvi ak omwen 15 karaktè.", "Modpas sa a twò komen, oswa se yon mo komen ak chif oswa senbòl alantou li.", "Non ou, adrès imèl ou oswa non òganizasyon ou pa yon modpas.",
        "Ranpli espas sa a.")]
    public async Task Both_pages_that_set_a_password_say_why_they_refuse_one(
        string language, string hint, string tooShort, string tooCommon, string ownWords, string empty)
    {
        var tenant = await factory.CreateTenantWithLanguagesAsync(language, language);
        var user = await factory.CreateUserAsync(tenant, language: language, firstName: "Wideline", lastName: "Belizaire");
        using var browser = factory.CreateBrowser();
        await browser.SignInAsync(tenant, user.Email!, TestData.Password);
        var changePage = tenant.Url("Auth/Account/ChangePassword");
        var link = await LinkForAsync(browser, tenant, user);

        // MVC reads a field of only spaces as an empty one.
        foreach (var (password, expected) in new[]
                 {
                     ("lamp by river!", tooShort), ("Password1234567!", tooCommon), ("Dragon123456789!", tooCommon), ("wideline.belizaire!", ownWords),
                     ("Test tenant 2026", ownWords), (new string(' ', 20), empty),
                 })
        {
            Assert.Contains(expected, await ReadAsync(await SetByLinkAsync(browser, tenant, link, password)));
            Assert.Contains(expected, await ReadAsync(await ChangeAsync(browser, tenant, TestData.Password, password)));
        }

        Assert.Contains(hint, await ReadAsync(await browser.GetAsync(link)));
        Assert.Contains(hint, await ReadAsync(await browser.GetAsync(changePage)));
        // Nothing changed: the password still opens a session, and the link still works.
        await AssertSignsInAsync(tenant, user, TestData.Password);
        await SetByLinkAsync(browser, tenant, link, "ti kreyòl la ap chante");
        await AssertSignsInAsync(tenant, user, "ti kreyòl la ap chante");
    }

    [Fact]
    public async Task Each_tenant_s_length_is_for_its_own_users_and_new_passwords_only()
    {
        const string ten = "lamp river";
        var (shorter, other) = (await factory.CreateTenantAsync(), await factory.CreateTenantAsync());
        await factory.ConfigureTenantAsync(shorter, new TenantSettingsChange(PasswordMinLength: 10));
        var (user, stranger) = (await factory.CreateUserAsync(shorter), await factory.CreateUserAsync(other));
        using var browser = factory.CreateBrowser();

        var link = await LinkForAsync(browser, shorter, user);
        var nine = await ReadAsync(await SetByLinkAsync(browser, shorter, link, "lamp pond"));
        await SetByLinkAsync(browser, shorter, link, ten);
        var refused = await ReadAsync(await SetByLinkAsync(browser, other, await LinkForAsync(browser, other, stranger), ten));
        // Raised later: the ten characters keep working, and the next password needs twenty.
        await factory.ConfigureTenantAsync(shorter, new TenantSettingsChange(PasswordMinLength: 20));

        Assert.Contains("Use at least 10 characters.", nine);
        Assert.Contains("At least 10 characters. A few unrelated words", nine);
        Assert.Contains("Use at least 15 characters.", refused);
        await AssertSignsInAsync(shorter, user, ten);
        await browser.SignInAsync(shorter, user.Email!, ten);
        Assert.Contains("Use at least 20 characters.", await ReadAsync(await ChangeAsync(browser, shorter, ten, "nineteen characters")));
        Assert.Equal(HttpStatusCode.Redirect, (await ChangeAsync(browser, shorter, ten, "exactly twenty chars")).StatusCode);
    }

    [Theory]
    [InlineData(NormalizationForm.FormC, NormalizationForm.FormD)]
    [InlineData(NormalizationForm.FormD, NormalizationForm.FormC)]
    public async Task A_password_with_an_accent_works_whichever_way_the_device_sends_it(NormalizationForm set, NormalizationForm typed)
    {
        const string password = "ti kreyòl la ap chante";
        var user = await factory.CreateUserAsync(factory.Tenant);
        using var browser = factory.CreateBrowser();

        await SetByLinkAsync(browser, factory.Tenant, await LinkForAsync(browser, factory.Tenant, user), password.Normalize(set));

        await AssertSignsInAsync(factory.Tenant, user, password.Normalize(typed));
    }

    [Theory]
    [InlineData("Short-1", PasswordRules.TooShort)]
    [InlineData("Password1234567!", PasswordRules.TooCommon)]
    [InlineData("first.operator.2026", PasswordRules.OwnWords)]
    public async Task The_bootstrap_administrator_follows_the_rules(string password, string code)
    {
        // The shared database has an administrator already: one of its own, empty.
        var database = $"bootstrap_{Guid.NewGuid():N}";
        await using (var connection = new NpgsqlConnection(factory.SuperuserConnectionString))
        {
            await connection.OpenAsync(Cancellation);
            await using var create = new NpgsqlCommand($"CREATE DATABASE {database} OWNER authserver_app", connection);
            await create.ExecuteNonQueryAsync(Cancellation);
        }

        var connectionString = new NpgsqlConnectionStringBuilder(factory.AppConnectionString) { Database = database }.ConnectionString;
        await using var server = factory.WithWebHostBuilder(builder =>
        {
            builder.UseSetting("ConnectionStrings:AuthServer", connectionString);
            builder.UseSetting("AuthServer:Bootstrap:Email", "first.operator@example.test");
            builder.UseSetting("AuthServer:Bootstrap:Password", password);
        });

        var error = Assert.ThrowsAny<Exception>(() => server.Services).ToString();

        Assert.Contains("Cannot create the bootstrap administrator: ", error);
        Assert.Contains(code, error);
        Assert.DoesNotContain(password, error);
        Assert.DoesNotContain("first.operator@example.test", error);
        NpgsqlConnection.ClearPool(new NpgsqlConnection(connectionString));
    }

    private async Task<string> LinkForAsync(TestBrowser browser, TestTenant tenant, User user)
    {
        await browser.SubmitFormAsync(tenant.Url("Auth/Account/ForgotPassword"), ("Input.Email", user.Email!));
        return TestData.LinkIn(await factory.Emails.WaitForAsync(user.Email!));
    }

    private static Task<HttpResponseMessage> SetByLinkAsync(TestBrowser browser, TestTenant tenant, string link, string password) =>
        browser.PostWithTokenFromAsync(link, tenant.Url("Auth/Account/Action"),
            ("Token", TestData.SecretOf(link)), ("Input.Password", password), ("Input.ConfirmPassword", password));

    private static Task<HttpResponseMessage> ChangeAsync(TestBrowser browser, TestTenant tenant, string current, string password) =>
        browser.SubmitFormAsync(tenant.Url("Auth/Account/ChangePassword"),
            ("Input.CurrentPassword", current), ("Input.NewPassword", password), ("Input.ConfirmPassword", password));

    private async Task AssertSignsInAsync(TestTenant tenant, User user, string password)
    {
        using var browser = factory.CreateBrowser();
        Assert.Equal(HttpStatusCode.Redirect, (await browser.TypePasswordAsync(tenant, user.Email!, password)).StatusCode);
    }

    // Decoded: Razor writes accents and apostrophes as entities.
    private static async Task<string> ReadAsync(HttpResponseMessage response) =>
        WebUtility.HtmlDecode(await response.Content.ReadAsStringAsync(Cancellation));
}
