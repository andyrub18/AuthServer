using System.Globalization;
using System.Text.Json.Nodes;
using AuthServer.Core.Directories;

namespace AuthServer.AspNetCore.Scim;

/// <summary>A user as SCIM shows them (ADR-0032).</summary>
internal static class ScimUserWriter
{
    /// <param name="clientId">Who asks: another client's external id isn't shown.</param>
    /// <param name="usersUrl">The absolute URL of the tenant's <c>/Users</c>.</param>
    public static JsonObject Write(DirectoryUser found, Guid clientId, string usersUrl)
    {
        var user = found.User;
        var resource = new JsonObject
        {
            ["schemas"] = new JsonArray(ScimSchemas.User),
            ["id"] = user.Id.ToString(),
        };
        if (found.ExternalIdFor(clientId) is { } externalId)
            resource["externalId"] = externalId;
        resource["userName"] = found.UserName;

        var name = new JsonObject();
        if (user.FirstName.Length > 0)
            name["givenName"] = user.FirstName;
        if (user.LastName.Length > 0)
            name["familyName"] = user.LastName;
        if (name.Count > 0)
        {
            resource["name"] = name;
            resource["displayName"] = user.FullName;
        }

        resource["emails"] = new JsonArray(new JsonObject { ["value"] = user.Email, ["type"] = "work", ["primary"] = true });
        if (user.Language is not null)
            resource["preferredLanguage"] = user.Language;
        resource["active"] = user.DisabledAt is null;
        resource["meta"] = new JsonObject
        {
            ["resourceType"] = "User",
            ["created"] = user.CreatedAt.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'", CultureInfo.InvariantCulture),
            ["location"] = Location(user.Id, usersUrl),
        };
        return resource;
    }

    public static string Location(Guid userId, string usersUrl) => $"{usersUrl}/{userId}";
}

/// <summary>
/// Which attributes a request wants back (RFC 7644, 3.9): those of <c>attributes</c> alone, or all but those of <c>excludedAttributes</c>.
/// <c>schemas</c> and <c>id</c> always come.
/// </summary>
internal sealed class ScimProjection
{
    private readonly List<ScimPath> _paths;
    private readonly bool _only;

    private ScimProjection(string names, bool only)
    {
        // A name that isn't one names nothing.
        _paths = [.. names.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Select(ScimPath.Read).OfType<ScimPath>()];
        _only = only;
    }

    /// <summary>Null: everything. The RFC lets a request have one of the two; <c>attributes</c> counts when both are there.</summary>
    public static ScimProjection? From(string? attributes, string? excludedAttributes) =>
        !string.IsNullOrWhiteSpace(attributes) ? new ScimProjection(attributes, only: true)
        : !string.IsNullOrWhiteSpace(excludedAttributes) ? new ScimProjection(excludedAttributes, only: false)
        : null;

    public JsonObject Apply(JsonObject resource)
    {
        foreach (var name in resource.Select(member => member.Key).ToList())
        {
            if (name is "schemas" or "id")
                continue;

            var named = _paths.Where(path => path.Is(name)).ToList();
            if (named.Count == 0)
            {
                if (_only)
                    resource.Remove(name);
            }
            else if (named.Any(path => path.SubAttribute is null))
            {
                if (!_only)
                    resource.Remove(name);
            }
            else
            {
                // Some parts of it, in the attribute itself or in each of its values.
                foreach (var value in resource[name] is JsonArray values ? values.OfType<JsonObject>() : [.. new[] { resource[name] }.OfType<JsonObject>()])
                {
                    foreach (var part in value.Select(member => member.Key).ToList())
                    {
                        if (named.Any(path => path.IsSub(part)) != _only)
                            value.Remove(part);
                    }
                }
            }
        }

        return resource;
    }
}
