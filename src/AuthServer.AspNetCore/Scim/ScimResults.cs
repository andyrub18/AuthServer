using System.Globalization;
using System.Text.Json.Nodes;
using AuthServer.AspNetCore.AdminApi;
using AuthServer.Core.Directories;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.Scim;

/// <summary>The URNs that name SCIM's schemas and messages (RFC 7643, RFC 7644).</summary>
internal static class ScimSchemas
{
    public const string User = "urn:ietf:params:scim:schemas:core:2.0:User";
    public const string ServiceProviderConfig = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";
    public const string ResourceType = "urn:ietf:params:scim:schemas:core:2.0:ResourceType";
    public const string Schema = "urn:ietf:params:scim:schemas:core:2.0:Schema";
    public const string ListResponse = "urn:ietf:params:scim:api:messages:2.0:ListResponse";
    public const string Error = "urn:ietf:params:scim:api:messages:2.0:Error";
}

/// <summary>
/// A refusal in SCIM's words (RFC 7644, 3.12). <paramref name="Detail"/> is for the directory's administrator: it names an attribute,
/// never a value.
/// </summary>
/// <param name="Type"><c>scimType</c>, for programs, when the RFC has one.</param>
internal sealed record ScimError(int Status, string? Type, string Detail)
{
    public static ScimError InvalidSyntax(string detail) => new(StatusCodes.Status400BadRequest, "invalidSyntax", detail);

    public static ScimError InvalidValue(string detail) => new(StatusCodes.Status400BadRequest, "invalidValue", detail);

    public static ScimError InvalidPath(string detail) => new(StatusCodes.Status400BadRequest, "invalidPath", detail);

    public static ScimError InvalidFilter(string detail) => new(StatusCodes.Status400BadRequest, "invalidFilter", detail);

    public static ScimError Mutability(string detail) => new(StatusCodes.Status400BadRequest, "mutability", detail);

    public static ScimError NoTarget(string detail) => new(StatusCodes.Status400BadRequest, "noTarget", detail);

    /// <summary>An expected failure from <see cref="DirectoryService"/>, whose messages already speak of SCIM's attributes.</summary>
    public static ScimError From(string? code, IReadOnlyList<string> messages)
    {
        if (code == DirectoryService.UserNameTaken.Code || code == DirectoryService.EmailTaken.Code)
            return new ScimError(StatusCodes.Status409Conflict, "uniqueness", messages[0]);
        if (code == DirectoryService.Protected.Code || code == DirectoryService.OtherDirectory.Code)
            return new ScimError(StatusCodes.Status403Forbidden, null, messages[0]);
        if (code == DirectoryService.NotFound.Code)
            return new ScimError(StatusCodes.Status404NotFound, null, messages[0]);
        if (code == DirectoryService.Conflict.Code)
            return new ScimError(StatusCodes.Status409Conflict, null, messages[0]);

        // The first message says that the user isn't valid, and the others why.
        return InvalidValue(string.Join(' ', messages.Count > 1 ? messages.Skip(1) : messages));
    }
}

/// <summary>SCIM's answers (ADR-0032), with AuthServer's own JSON options: a host app's change nothing here.</summary>
internal static class ScimResults
{
    public const string ContentType = "application/scim+json";

    public static IResult Ok(JsonObject value, int statusCode = StatusCodes.Status200OK) =>
        Results.Json(value, AdminApiResults.Json, ContentType, statusCode);

    public static IResult Error(ScimError error)
    {
        var body = new JsonObject
        {
            ["schemas"] = new JsonArray(ScimSchemas.Error),
            ["status"] = error.Status.ToString(CultureInfo.InvariantCulture),
        };
        if (error.Type is not null)
            body["scimType"] = error.Type;
        body["detail"] = error.Detail;
        return Ok(body, error.Status);
    }

    public static IResult Error(int statusCode, string detail) => Error(new ScimError(statusCode, null, detail));

    public static JsonObject List(IEnumerable<JsonObject> resources, int total, int startIndex)
    {
        var items = new JsonArray([.. resources]);
        return new JsonObject
        {
            ["schemas"] = new JsonArray(ScimSchemas.ListResponse),
            ["totalResults"] = total,
            ["startIndex"] = startIndex,
            ["itemsPerPage"] = items.Count,
            ["Resources"] = items,
        };
    }
}

/// <summary>Marks the SCIM endpoints: a refused token gets SCIM's error there, not the admin API's.</summary>
internal sealed class ScimEndpointMetadata
{
    public static readonly ScimEndpointMetadata Instance = new();

    private ScimEndpointMetadata()
    {
    }

    public static bool IsOn(HttpContext context) => context.GetEndpoint()?.Metadata.GetMetadata<ScimEndpointMetadata>() is not null;
}
