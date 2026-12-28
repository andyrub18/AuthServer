using System.Text.Json;
using AuthServer.Core.Directories;
using AuthServer.Core.Users;

namespace AuthServer.AspNetCore.Scim;

/// <summary>
/// What a directory's request says of a user (ADR-0032): the whole of them (<c>POST</c>, <c>PUT</c>) or some changes (<c>PATCH</c>). The
/// request is read to its end before anything is saved, so one wrong operation leaves the user as they were. An attribute that AuthServer
/// doesn't keep is ignored, a password among them. A value it can't keep is refused, naming the attribute and never the value.
/// </summary>
internal sealed class ScimUserReader
{
    private const string EmailNeeded = "emails: an address is required, since userName isn't one.";

    // The user as the requests found them, for the operations that depend on it. Null for a new one.
    private readonly DirectoryUser? _current;

    private string? _userName;
    private string? _externalId;
    private string? _firstName;
    private string? _lastName;
    private string? _language;
    private string? _email;
    private bool _emailRemoved;
    private bool? _active;

    private ScimUserReader(DirectoryUser? current) => _current = current;

    private enum Operation
    {
        Add,
        Replace,
        Remove,
    }

    /// <summary>A new user.</summary>
    /// <param name="isEmailAddress">Whether a <c>userName</c> can serve as the user's email address, when no other is given.</param>
    public static (NewDirectoryUser? User, ScimError? Error) ReadNew(JsonElement body, Func<string, bool> isEmailAddress)
    {
        var reader = new ScimUserReader(null) { _emailRemoved = true };
        var error = reader.SetAll(body, Operation.Replace) ?? reader.RequireUserName() ?? reader.SettleEmail(isEmailAddress);
        return error is null
            ? (new NewDirectoryUser(reader._userName!, reader._email!, reader._externalId, reader._firstName, reader._lastName, reader._language,
                reader._active ?? true), null)
            : (null, error);
    }

    /// <summary>
    /// The whole of an existing user: what the body leaves out is cleared, but whether they're active, which only its own words change.
    /// </summary>
    public static (DirectoryChanges? Changes, ScimError? Error) ReadWhole(JsonElement body, DirectoryUser current, Func<string, bool> isEmailAddress)
    {
        var reader = new ScimUserReader(current)
        {
            _emailRemoved = true,
            _externalId = string.Empty,
            _firstName = string.Empty,
            _lastName = string.Empty,
            _language = string.Empty,
        };
        var error = reader.SetAll(body, Operation.Replace) ?? reader.RequireUserName() ?? reader.SettleEmail(isEmailAddress);
        return error is null ? (reader.Changes(), null) : (null, error);
    }

    /// <summary>A <c>PATCH</c>'s operations (RFC 7644, 3.5.2), in order.</summary>
    public static (DirectoryChanges? Changes, ScimError? Error) ReadPatch(JsonElement body, DirectoryUser current, Func<string, bool> isEmailAddress)
    {
        var reader = new ScimUserReader(current);
        if (ScimJson.Find(body, "Operations") is not { ValueKind: JsonValueKind.Array } operations || operations.GetArrayLength() == 0)
            return (null, ScimError.InvalidSyntax("Operations: a list of at least one operation is required."));

        foreach (var operation in operations.EnumerateArray())
        {
            if (reader.Apply(operation) is { } refused)
                return (null, refused);
        }

        return reader.SettleEmail(isEmailAddress) is { } error ? (null, error) : (reader.Changes(), null);
    }

    private DirectoryChanges Changes() => new(_userName, _email, _externalId, _firstName, _lastName, _language, _active);

    private ScimError? Apply(JsonElement operation)
    {
        if (operation.ValueKind is not JsonValueKind.Object)
            return ScimError.InvalidSyntax("Operations: each one is an object.");

        // "Add", "Replace" and "Remove" in any case: Entra ID capitalizes them.
        Operation? kind = ScimJson.Find(operation, "op") is { ValueKind: JsonValueKind.String } op
            ? op.GetString()!.ToUpperInvariant() switch
            {
                "ADD" => Operation.Add,
                "REPLACE" => Operation.Replace,
                "REMOVE" => Operation.Remove,
                _ => null,
            }
            : null;
        if (kind is not { } known)
            return ScimError.InvalidSyntax("Operations: op is 'add', 'replace' or 'remove'.");

        var value = ScimJson.Find(operation, "value");
        var path = ScimJson.Find(operation, "path");
        if (path is null or { ValueKind: JsonValueKind.Null })
        {
            if (known is Operation.Remove)
                return ScimError.NoTarget("Operations: a 'remove' needs a path.");
            return value is { ValueKind: JsonValueKind.Object } members
                ? SetAll(members, known)
                : ScimError.InvalidValue("Operations: without a path, the value is an object of attributes.");
        }

        if (path is not { ValueKind: JsonValueKind.String } text || ScimPath.Read(text.GetString()!) is not { } target)
            return ScimError.InvalidPath("Operations: a path isn't one that SCIM defines.");
        if (target.Is("id") || target.Is("meta") || target.Is("schemas"))
            return ScimError.Mutability($"{target.Attribute}: only the server sets it.");
        if (known is not Operation.Remove && value is null)
            return ScimError.InvalidValue("Operations: an 'add' or a 'replace' needs a value.");

        return Set(target, value ?? default, known);
    }

    // Each member's name is a path too: Entra ID sends "name.givenName" and "emails[type eq \"work\"].value" as names. One that isn't a path,
    // or that the server sets itself, such as the id, says nothing to change.
    private ScimError? SetAll(JsonElement members, Operation operation)
    {
        foreach (var member in members.EnumerateObject())
        {
            if (ScimPath.Read(member.Name) is { } path && Set(path, member.Value, operation) is { } error)
                return error;
        }

        return null;
    }

    private ScimError? Set(ScimPath path, JsonElement value, Operation operation)
    {
        // The User schema's own name: the user itself.
        if (path.Attribute.Length == 0)
            return value.ValueKind is JsonValueKind.Object ? SetAll(value, operation) : null;
        if (path.Is("emails"))
            return SetEmails(path, value, operation);
        if (path.Is("name"))
            return SetName(path, value, operation);

        var cleared = operation is Operation.Remove || value.ValueKind is JsonValueKind.Null;
        if (path.Is("userName"))
        {
            if (NotSimple(path) is { } refused)
                return refused;
            return operation is Operation.Remove ? ScimError.Mutability("userName: it can't be removed.") : Text("userName", value, out _userName);
        }

        if (path.Is("externalId"))
            return NotSimple(path) ?? Text("externalId", value, cleared, ref _externalId);

        if (path.Is("active"))
        {
            if (NotSimple(path) is { } refused)
                return refused;
            if (cleared || ScimJson.ReadFlag(value) is not { } active)
                return ScimError.InvalidValue("active: it's true or false.");
            _active = active;
            return null;
        }

        if (path.Is("preferredLanguage"))
        {
            string? sent = null;
            if ((NotSimple(path) ?? Text("preferredLanguage", value, cleared, ref sent)) is { } refused)
                return refused;
            // RFC 7643 lets it be a whole Accept-Language header ("fr, en;q=0.8"). Only a single tag is a language of ours.
            var language = sent!.Trim();
            if (language.Length == 0 || UserAdminService.IsLanguageTag(language))
                _language = language;
            return null;
        }

        return null;
    }

    private ScimError? SetName(ScimPath path, JsonElement value, Operation operation)
    {
        if (path.Filter is not null)
            return ScimError.InvalidPath("name: it holds one value, without a filter.");

        var cleared = operation is Operation.Remove || value.ValueKind is JsonValueKind.Null;
        if (path.IsSub("givenName"))
            return Text("name.givenName", value, cleared, ref _firstName);
        if (path.IsSub("familyName"))
            return Text("name.familyName", value, cleared, ref _lastName);
        if (path.SubAttribute is not null)
            return null;

        if (cleared)
        {
            (_firstName, _lastName) = (string.Empty, string.Empty);
            return null;
        }

        if (value.ValueKind is not JsonValueKind.Object)
            return ScimError.InvalidValue("name: it's an object.");
        foreach (var member in value.EnumerateObject())
        {
            if (SetName(new ScimPath(path.Attribute, null, member.Name), member.Value, operation) is { } error)
                return error;
        }

        return null;
    }

    // AuthServer keeps one address, which it shows as the work one and the primary one.
    private ScimError? SetEmails(ScimPath path, JsonElement value, Operation operation)
    {
        if (path.Filter is not null)
        {
            if (IsOurs(path.Filter) is not { } ours)
                return ScimError.InvalidPath("emails: the filter between the brackets isn't one that is supported.");
            if (!ours)
                return null;
        }

        var cleared = operation is Operation.Remove || value.ValueKind is JsonValueKind.Null;
        if (path.SubAttribute is not null)
            return !path.IsSub("value") ? null : cleared ? RemoveEmail() : TakeEmail(value);
        if (cleared)
            return RemoveEmail();

        // One address, or a list of them.
        if (value.ValueKind is JsonValueKind.Object)
        {
            if (path.Filter is not null)
                return ScimJson.Find(value, "value") is { ValueKind: not JsonValueKind.Null } address ? TakeEmail(address) : null;
            return Choose([value], operation);
        }

        return value.ValueKind is JsonValueKind.Array
            ? Choose(value.EnumerateArray(), operation)
            : ScimError.InvalidValue("emails: it's a list of objects, each with a value.");
    }

    // The primary address, else the work one, else the first. One that is added next to ours replaces it only as the primary or work one.
    private ScimError? Choose(IEnumerable<JsonElement> emails, Operation operation)
    {
        (JsonElement Address, int Rank)? best = null;
        foreach (var email in emails)
        {
            if (email.ValueKind is not JsonValueKind.Object)
                return ScimError.InvalidValue("emails: it's a list of objects, each with a value.");
            if (ScimJson.Find(email, "value") is not { ValueKind: not JsonValueKind.Null } address)
                continue;

            var rank = ScimJson.Find(email, "primary") is { } primary && ScimJson.ReadFlag(primary) is true ? 2
                : ScimJson.Find(email, "type") is { ValueKind: JsonValueKind.String } type && IsWork(type.GetString()) ? 1
                : 0;
            if (best is null || rank > best.Value.Rank)
                best = (address, rank);
        }

        if (operation is Operation.Add)
            return best is { Rank: > 0 } added ? TakeEmail(added.Address) : null;
        return best is { } chosen ? TakeEmail(chosen.Address) : RemoveEmail();
    }

    // Whether a filter such as [type eq "work"] picks the one address there is. Null when it isn't a filter we read.
    private bool? IsOurs(string filter)
    {
        if (ScimCondition.ReadAll(filter) is not { } conditions)
            return null;

        var ours = true;
        foreach (var (path, value) in conditions)
        {
            ours &= path is { Filter: null, SubAttribute: null }
                && (path.Is("type") ? IsWork(value?.Text)
                    : path.Is("primary") ? (value?.Flag ?? ScimJson.ReadFlag(value?.Text)) is true
                    : path.Is("value") && value?.Text is { } address
                        && string.Equals(address, _email ?? _current?.User.Email, StringComparison.OrdinalIgnoreCase));
        }

        return ours;
    }

    private static bool IsWork(string? type) => string.Equals(type, "work", StringComparison.OrdinalIgnoreCase);

    private ScimError? TakeEmail(JsonElement value)
    {
        if (Text("emails", value, out var address) is { } error)
            return error;
        if (string.IsNullOrWhiteSpace(address))
            return RemoveEmail();
        (_email, _emailRemoved) = (address, false);
        return null;
    }

    private ScimError? RemoveEmail()
    {
        (_email, _emailRemoved) = (null, true);
        return null;
    }

    // At the end, when the request's last word on userName is known.
    private ScimError? SettleEmail(Func<string, bool> isEmailAddress)
    {
        if (!_emailRemoved)
            return null;

        var userName = _userName ?? _current?.UserName;
        if (userName is null || !isEmailAddress(userName))
            return ScimError.InvalidValue(EmailNeeded);
        _email = userName;
        return null;
    }

    private ScimError? RequireUserName() => string.IsNullOrWhiteSpace(_userName) ? ScimError.InvalidValue("userName: a value is required.") : null;

    private static ScimError? NotSimple(ScimPath path) =>
        path is { Filter: null, SubAttribute: null } ? null : ScimError.InvalidPath($"{path.Attribute}: it holds one value, without parts.");

    private static ScimError? Text(string attribute, JsonElement value, bool cleared, ref string? kept)
    {
        if (cleared)
        {
            kept = string.Empty;
            return null;
        }

        if (Text(attribute, value, out var text) is { } error)
            return error;
        kept = text;
        return null;
    }

    private static ScimError? Text(string attribute, JsonElement value, out string? text)
    {
        text = value.ValueKind is JsonValueKind.String ? value.GetString() : null;
        return text is null ? ScimError.InvalidValue($"{attribute}: it's a text.") : null;
    }
}
