using System.Net;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>The sign-in page's answers around ADR-0023's limits.</summary>
public static class Limits
{
    private const string TooMany = "Too many attempts. Try again in a few minutes.";
    private const string Invalid = "Invalid email or password. After several failed attempts, wait a few minutes before trying again, or set a new password.";

    /// <summary>An email address without an account.</summary>
    public static string Nobody => $"{TestData.Unique("nobody")}@example.test";

    /// <summary>The one answer for every password that was checked and refused.</summary>
    public static async Task AssertRefusedPasswordAsync(HttpResponseMessage response)
    {
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains(Invalid, await ReadAsync(response));
    }

    /// <summary>A page's answer once a limit is reached: nothing was checked.</summary>
    /// <param name="retryAfter">The seconds its <c>Retry-After</c> must give; any, by default.</param>
    public static async Task AssertLimitedAsync(HttpResponseMessage response, int? retryAfter = null)
    {
        Assert.Equal(HttpStatusCode.TooManyRequests, response.StatusCode);
        var page = await ReadAsync(response);
        Assert.Contains(TooMany, page);
        Assert.DoesNotContain(Invalid, page);
        Assert.NotNull(response.Headers.RetryAfter?.Delta);
        if (retryAfter is { } seconds)
            Assert.Equal(TimeSpan.FromSeconds(seconds), response.Headers.RetryAfter.Delta);
    }

    private static Task<string> ReadAsync(HttpResponseMessage response) =>
        response.Content.ReadAsStringAsync(TestContext.Current.CancellationToken);
}
