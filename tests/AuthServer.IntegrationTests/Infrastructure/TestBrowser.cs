using System.Net;
using System.Text.RegularExpressions;

namespace AuthServer.IntegrationTests.Infrastructure;

public sealed partial class TestBrowser(HttpClient http, CookieContainer cookies) : IDisposable
{
    public HttpClient Http { get; } = http;

    /// <summary>The browser's cookies, for tests that look at a cookie's path or replay one where a browser wouldn't send it.</summary>
    public CookieContainer Cookies { get; } = cookies;

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    public Task<HttpResponseMessage> GetAsync(string url) => Http.GetAsync(url, Cancellation);

    /// <summary>Loads the page at <paramref name="url"/>, then posts its form with these fields and the antiforgery token.</summary>
    public Task<HttpResponseMessage> SubmitFormAsync(string url, params IEnumerable<(string Name, string Value)> fields) =>
        PostWithTokenFromAsync(url, url, fields);

    /// <summary>
    /// Takes the antiforgery token from the form on <paramref name="pageUrl"/> and posts to <paramref name="postUrl"/>:
    /// for a page that shows no form, such as one that answers 404 to a GET.
    /// </summary>
    public async Task<HttpResponseMessage> PostWithTokenFromAsync(string pageUrl, string postUrl, params IEnumerable<(string Name, string Value)> fields)
    {
        var content = new FormUrlEncodedContent(fields
            .Select(field => KeyValuePair.Create(field.Name, field.Value))
            .Append(KeyValuePair.Create("__RequestVerificationToken", await AntiforgeryTokenOfAsync(pageUrl))));

        return await Http.PostAsync(postUrl, content, Cancellation);
    }

    /// <summary>
    /// Presses a button of <paramref name="page"/>, a page this browser loaded: posts the form that holds the button to the form's own
    /// address, with its hidden fields. For a form that posts to another page, whose address the page chooses.
    /// </summary>
    public Task<HttpResponseMessage> PressAsync(string page, string button)
    {
        var (form, pressed) = Assert.Single(
            from found in Forms().Matches(page)
            from candidate in Buttons().Matches(found.Groups["content"].Value)
            where WebUtility.HtmlDecode(candidate.Groups["text"].Value).Trim() == button
            select (found, candidate));

        var fields = HiddenFields().Matches(form.Groups["content"].Value).Select(field => field.Value).Append(pressed.Groups["tag"].Value)
            .Select(tag => KeyValuePair.Create(Attribute(tag, "name"), Attribute(tag, "value")))
            .Where(field => field.Key is not null);
        return Http.PostAsync(Attribute(form.Groups["tag"].Value, "action"), new FormUrlEncodedContent(fields!), Cancellation);
    }

    /// <summary>Posts a file as a <c>multipart/form-data</c> form does, with the antiforgery token from the form on <paramref name="pageUrl"/>.</summary>
    public async Task<HttpResponseMessage> PostFileWithTokenFromAsync(
        string pageUrl, string postUrl, string field, string fileName, string contentType, byte[] file)
    {
        var part = new ByteArrayContent(file);
        part.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue(contentType);
        using var content = new MultipartFormDataContent
        {
            { new StringContent(await AntiforgeryTokenOfAsync(pageUrl)), "__RequestVerificationToken" },
            { part, field, fileName },
        };

        return await Http.PostAsync(postUrl, content, Cancellation);
    }

    /// <summary>Signs in through the login page, outside any OpenID Connect flow.</summary>
    public async Task SignInAsync(TestTenant tenant, string email, string password)
    {
        var response = await SubmitFormAsync(tenant.Url("Auth/Account/Login"), ("Input.Email", email), ("Input.Password", password));
        Assert.Equal(HttpStatusCode.Redirect, response.StatusCode);
    }

    public void Dispose() => Http.Dispose();

    private async Task<string> AntiforgeryTokenOfAsync(string pageUrl)
    {
        var page = await Http.GetStringAsync(pageUrl, Cancellation);
        var token = AntiforgeryToken().Match(page);
        Assert.True(token.Success, $"No form found on {pageUrl}.");
        return WebUtility.HtmlDecode(token.Groups[1].Value);
    }

    private static string? Attribute(string tag, string name) =>
        Regex.Match(tag, $"\\s{name}=\"([^\"]*)\"") is { Success: true } match ? WebUtility.HtmlDecode(match.Groups[1].Value) : null;

    [GeneratedRegex("(?<tag><form[^>]*>)(?<content>.*?)</form>", RegexOptions.Singleline)]
    private static partial Regex Forms();

    [GeneratedRegex("(?<tag><button[^>]*>)(?<text>[^<]*)</button>")]
    private static partial Regex Buttons();

    [GeneratedRegex("<input[^>]*type=\"hidden\"[^>]*>")]
    private static partial Regex HiddenFields();

    [GeneratedRegex("name=\"__RequestVerificationToken\" type=\"hidden\" value=\"([^\"]+)\"")]
    private static partial Regex AntiforgeryToken();
}
