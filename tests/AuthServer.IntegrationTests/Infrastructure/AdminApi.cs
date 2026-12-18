using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>Calls the admin API as a product's back end does: a bearer token, JSON in and out.</summary>
public static class AdminApi
{
    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    /// <summary>Sends a call; a <paramref name="cancellationToken"/> other than the test's lets a test drop the connection.</summary>
    public static Task<HttpResponseMessage> SendAsync(
        HttpClient http, TestTenant tenant, string? token, HttpMethod method, string path, object? body = null,
        CancellationToken? cancellationToken = null)
    {
        var request = new HttpRequestMessage(method, tenant.Url($"api/admin/v1/{path.TrimStart('/')}"));
        if (token is not null)
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (body is not null)
            request.Content = body as HttpContent ?? JsonContent.Create(body);
        return http.SendAsync(request, cancellationToken ?? Cancellation);
    }

    /// <summary>An image as a request's body, with its <c>Content-Type</c>: what <c>PUT /tenant/logo</c> takes.</summary>
    public static ByteArrayContent Image(byte[] content, string contentType)
    {
        var image = new ByteArrayContent(content);
        image.Headers.ContentType = new MediaTypeHeaderValue(contentType);
        return image;
    }

    public static async Task<JsonElement> ReadJsonAsync(HttpResponseMessage response)
    {
        var text = await response.Content.ReadAsStringAsync(Cancellation);
        return JsonDocument.Parse(text).RootElement.Clone();
    }

    /// <summary>Reads a problem (RFC 9457) and returns its stable code.</summary>
    public static async Task<string?> ProblemCodeAsync(HttpResponseMessage response)
    {
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var problem = await ReadJsonAsync(response);
        Assert.Equal((int)response.StatusCode, problem.GetProperty("status").GetInt32());
        return problem.GetProperty("code").GetString();
    }
}
