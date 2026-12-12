using System.Net;
using System.Text.RegularExpressions;

namespace AuthServer.IntegrationTests.Infrastructure;

public sealed partial class TestBrowser(HttpClient http) : IDisposable
{
    public HttpClient Http { get; } = http;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public Task<HttpResponseMessage> GetAsync(string url) => Http.GetAsync(url, Cancellation);

    /// <summary>Loads the page at <paramref name="url"/>, then posts its form with these fields and the antiforgery token.</summary>
    public async Task<HttpResponseMessage> SubmitFormAsync(string url, params IEnumerable<(string Name, string Value)> fields)
    {
        var page = await Http.GetStringAsync(url, Cancellation);
        var token = AntiforgeryToken().Match(page);
        Assert.True(token.Success, $"No form found on {url}.");

        var content = new FormUrlEncodedContent(fields
            .Select(field => KeyValuePair.Create(field.Name, field.Value))
            .Append(KeyValuePair.Create("__RequestVerificationToken", WebUtility.HtmlDecode(token.Groups[1].Value))));

        return await Http.PostAsync(url, content, Cancellation);
    }

    /// <summary>Signs in through the login page, outside any OpenID Connect flow.</summary>
    public async Task SignInAsync(string email, string password)
    {
        var response = await SubmitFormAsync("/Auth/Account/Login", ("Input.Email", email), ("Input.Password", password));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    public void Dispose() => Http.Dispose();

    [GeneratedRegex("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryToken();
}
