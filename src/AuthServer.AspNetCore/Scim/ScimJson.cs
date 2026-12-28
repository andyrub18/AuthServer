using System.Text.Json;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.Scim;

/// <summary>Reading SCIM's JSON (ADR-0032): names in any case, true and false as text too, since Entra ID sends <c>"False"</c>.</summary>
internal static class ScimJson
{
    /// <summary>
    /// The largest body, in bytes. One user, or the changes to one, takes a few thousand; in memory, JSON made of many small parts takes
    /// tens of times its size. The web server's own limit is the host app's to set.
    /// </summary>
    public const int MaxBodySize = 256 * 1024;

    /// <summary>The body, when it's a JSON object whose every text can be read; else what's wrong.</summary>
    public static async Task<(JsonElement Body, ScimError? Error)> ReadAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        // application/scim+json, or application/json as some directories send.
        if (!request.HasJsonContentType())
            return (default, new ScimError(StatusCodes.Status415UnsupportedMediaType, null, $"Send the body as {ScimResults.ContentType}."));

        using var bytes = await ReadBytesAsync(request, cancellationToken);
        if (bytes is null)
            return (default, new ScimError(StatusCodes.Status413PayloadTooLarge, null, $"The body is larger than {MaxBodySize / 1024} KB."));

        try
        {
            using var document = await JsonDocument.ParseAsync(bytes, cancellationToken: cancellationToken);
            var body = document.RootElement.Clone();
            return body.ValueKind is JsonValueKind.Object && IsReadable(body)
                ? (body, null)
                : (default, ScimError.InvalidSyntax("The body isn't a JSON object."));
        }
        catch (JsonException)
        {
            // Its message can quote the body.
            return (default, ScimError.InvalidSyntax("The body isn't JSON."));
        }
    }

    /// <summary>A member by its name in any case; the last one when it's there twice.</summary>
    public static JsonElement? Find(JsonElement parent, string name)
    {
        JsonElement? found = null;
        foreach (var member in parent.EnumerateObject())
        {
            if (string.Equals(member.Name, name, StringComparison.OrdinalIgnoreCase))
                found = member.Value;
        }

        return found;
    }

    public static bool? ReadFlag(JsonElement value) => value.ValueKind switch
    {
        JsonValueKind.True => true,
        JsonValueKind.False => false,
        JsonValueKind.String => ReadFlag(value.GetString()),
        _ => null,
    };

    public static bool? ReadFlag(ReadOnlySpan<char> text) =>
        text.Equals("true", StringComparison.OrdinalIgnoreCase) ? true
        : text.Equals("false", StringComparison.OrdinalIgnoreCase) ? false
        : null;

    /// <summary>The text that a JSON string, quotes included, stands for.</summary>
    public static bool TryUnescape(ReadOnlySpan<char> quoted, out string value)
    {
        value = string.Empty;
        try
        {
            using var document = JsonDocument.Parse(quoted.ToString());
            value = document.RootElement.GetString() ?? string.Empty;
            return true;
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            // Not JSON, or half of a character.
            return false;
        }
    }

    // Null when there are more than the largest body has, whether the request says so or not.
    private static async Task<MemoryStream?> ReadBytesAsync(HttpRequest request, CancellationToken cancellationToken)
    {
        if (request.ContentLength > MaxBodySize)
            return null;

        var bytes = new MemoryStream();
        var buffer = new byte[16 * 1024];
        int count;
        while ((count = await request.Body.ReadAsync(buffer, cancellationToken)) > 0)
        {
            if (bytes.Length + count > MaxBodySize)
                return null;
            bytes.Write(buffer, 0, count);
        }

        bytes.Position = 0;
        return bytes;
    }

    // A JSON text can hold half of a character (\ud800), which System.Text.Json only finds out, with an exception, when it's read.
    private static bool IsReadable(JsonElement element)
    {
        try
        {
            switch (element.ValueKind)
            {
                case JsonValueKind.String:
                    _ = element.GetString();
                    return true;
                case JsonValueKind.Array:
                    return element.EnumerateArray().All(IsReadable);
                case JsonValueKind.Object:
                    return element.EnumerateObject().All(member => member.Name is not null && IsReadable(member.Value));
                default:
                    return true;
            }
        }
        catch (InvalidOperationException)
        {
            return false;
        }
    }
}
