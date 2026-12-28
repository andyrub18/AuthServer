using System.Text.Json.Nodes;
using AuthServer.Core.Directories;

namespace AuthServer.AspNetCore.Scim;

/// <summary>What the SCIM endpoint says of itself (RFC 7644, 4): what it can do, and which attributes a user has (ADR-0032).</summary>
internal static class ScimDiscovery
{
    public static JsonObject ServiceProviderConfig(string root) => new()
    {
        ["schemas"] = new JsonArray(ScimSchemas.ServiceProviderConfig),
        ["patch"] = new JsonObject { ["supported"] = true },
        ["bulk"] = new JsonObject { ["supported"] = false, ["maxOperations"] = 0, ["maxPayloadSize"] = 0 },
        ["filter"] = new JsonObject { ["supported"] = true, ["maxResults"] = DirectoryService.MaxPageSize },
        ["changePassword"] = new JsonObject { ["supported"] = false },
        ["sort"] = new JsonObject { ["supported"] = false },
        ["etag"] = new JsonObject { ["supported"] = false },
        ["authenticationSchemes"] = new JsonArray(new JsonObject
        {
            ["type"] = "oauthbearertoken",
            ["name"] = "OAuth 2.0 bearer token",
            ["description"] = "An access token from this tenant's token endpoint, with the client credentials grant.",
            ["specUri"] = "https://www.rfc-editor.org/rfc/rfc6750.html",
            ["primary"] = true,
        }),
        ["meta"] = Meta("ServiceProviderConfig", $"{root}/ServiceProviderConfig"),
    };

    public static JsonObject UserResourceType(string root) => new()
    {
        ["schemas"] = new JsonArray(ScimSchemas.ResourceType),
        ["id"] = "User",
        ["name"] = "User",
        ["description"] = "A person who can sign in.",
        ["endpoint"] = "/Users",
        ["schema"] = ScimSchemas.User,
        ["meta"] = Meta("ResourceType", $"{root}/ResourceTypes/User"),
    };

    public static JsonObject UserSchema(string root) => new()
    {
        ["schemas"] = new JsonArray(ScimSchemas.Schema),
        ["id"] = ScimSchemas.User,
        ["name"] = "User",
        ["description"] = "A person who can sign in.",
        ["attributes"] = new JsonArray(
            Text("userName", "The directory's name for the user, unique in the tenant.", required: true, uniqueness: "server"),
            Complex("name", "The user's name.", multiValued: false,
                Text("givenName", "First name."),
                Text("familyName", "Last name.")),
            Text("displayName", "Made from the name.", mutability: "readOnly"),
            Complex("emails", "The user's one email address. Without any, the userName, when it is an address.", multiValued: true,
                Text("value", "The address, unique in the tenant.", uniqueness: "server"),
                Text("type", "Always 'work'."),
                Attribute("primary", "boolean", "Always true.")),
            Text("preferredLanguage", "The language of the user's pages and emails, as a language tag."),
            Attribute("active", "boolean", "Whether the user may sign in.")),
        ["meta"] = Meta("Schema", $"{root}/Schemas/{ScimSchemas.User}"),
    };

    private static JsonObject Text(
        string name, string description, bool required = false, string mutability = "readWrite", string uniqueness = "none")
    {
        var attribute = Attribute(name, "string", description, required, mutability);
        attribute["caseExact"] = false;
        attribute["uniqueness"] = uniqueness;
        return attribute;
    }

    private static JsonObject Complex(string name, string description, bool multiValued, params JsonNode[] parts)
    {
        var attribute = Attribute(name, "complex", description);
        attribute["multiValued"] = multiValued;
        attribute["subAttributes"] = new JsonArray(parts);
        return attribute;
    }

    private static JsonObject Attribute(string name, string type, string description, bool required = false, string mutability = "readWrite") => new()
    {
        ["name"] = name,
        ["type"] = type,
        ["multiValued"] = false,
        ["description"] = description,
        ["required"] = required,
        ["mutability"] = mutability,
        ["returned"] = "default",
    };

    private static JsonObject Meta(string resourceType, string location) => new()
    {
        ["resourceType"] = resourceType,
        ["location"] = location,
    };
}
