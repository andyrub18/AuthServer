using System.Text.Json;
using System.Text.Json.Serialization;
using AuthServer.Core;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// An RFC 9457 problem, with a stable <c>code</c> for programs (ADR-0004). <c>detail</c> is for people and may change.
/// </summary>
internal sealed record AdminProblem(
    string Type,
    string Title,
    int Status,
    string Code,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Detail = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? Errors = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] Guid? UserId = null,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] IReadOnlyList<string>? ClientIds = null);

/// <summary>
/// The admin API's JSON, in and out. Its own serializer options, never the host app's: an app embedding AuthServer may name or
/// convert things its own way, and the API's contract must not change with it.
/// </summary>
internal static class AdminApiResults
{
    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false) },
        // A misspelt or unknown member is an error, not something to drop quietly.
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
    };

    public const string ProblemContentType = "application/problem+json";

    public static IResult Ok<T>(T value, int statusCode = StatusCodes.Status200OK) =>
        Results.Json(value, Json, "application/json", statusCode);

    public static IResult Problem(
        int statusCode,
        string code,
        string? detail = null,
        IReadOnlyList<string>? errors = null,
        Guid? userId = null,
        IReadOnlyList<string>? clientIds = null) =>
        Results.Json(
            new AdminProblem("about:blank", ReasonPhrases.GetReasonPhrase(statusCode), statusCode, code, detail, errors, userId, clientIds),
            Json,
            ProblemContentType,
            statusCode);

    /// <summary>An expected failure from Core, with its code; its first message is the detail, the others its errors.</summary>
    public static IResult Problem(int statusCode, AdminResult result) => Problem(statusCode, result.Code ?? ValidationFailed, result.Errors);

    public static IResult Problem<T>(int statusCode, AdminResult<T> result) => Problem(statusCode, result.Code ?? ValidationFailed, result.Errors);

    public static IResult NotFound(string code, string detail) => Problem(StatusCodes.Status404NotFound, code, detail);

    /// <summary>An expected failure from Core with a known error, such as a conflict: its own message is the detail.</summary>
    public static IResult Problem(int statusCode, AdminError error) => Problem(statusCode, error.Code, error.Message);

    public static IResult Invalid(params IReadOnlyList<string> errors) =>
        Problem(StatusCodes.Status400BadRequest, ValidationFailed, "The request is not valid.", errors);

    public const string ValidationFailed = "validation_failed";

    /// <summary>Reads a JSON body with the API's own options; a body that isn't one gets its problem instead.</summary>
    public static async Task<(T? Value, IResult? Problem)> ReadAsync<T>(HttpRequest request, CancellationToken cancellationToken)
        where T : class
    {
        if (!request.HasJsonContentType())
            return (null, Problem(StatusCodes.Status415UnsupportedMediaType, "unsupported_media_type",
                "Send the body as application/json (or application/merge-patch+json for a PATCH)."));

        try
        {
            var value = await request.ReadFromJsonAsync<T>(Json, cancellationToken);
            return value is null ? (null, Invalid("The body is empty.")) : (value, null);
        }
        catch (JsonException exception)
        {
            // The path names the member ($.email), never its value.
            return (null, Invalid(exception.Path is { Length: > 1 } path
                ? $"The body is not valid at '{path}'."
                : "The body isn't the expected JSON: a required member is missing, or it isn't JSON."));
        }
    }

    private static IResult Problem(int statusCode, string code, IReadOnlyList<string> messages) =>
        Problem(statusCode, code, messages.FirstOrDefault(), messages.Count > 1 ? [.. messages.Skip(1)] : null);
}
