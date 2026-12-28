using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using AuthServer.AspNetCore.Scim;
using AuthServer.Core.Directories;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Primitives;

namespace AuthServer.Tests;

/// <summary>What SCIM's requests say (ADR-0032): paths, filters, whole users and patches, read before anything is saved.</summary>
public sealed class ScimTests
{
    private const string UserSchema = "urn:ietf:params:scim:schemas:core:2.0:User";
    private const string Enterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User";

    private static readonly Guid Client = Guid.CreateVersion7();

    [Theory]
    [InlineData("userName", "userName", null, null)]
    [InlineData("name.familyName", "name", null, "familyName")]
    [InlineData("emails[type eq \"work\"].value", "emails", "type eq \"work\"", "value")]
    [InlineData("emails[value eq \"a]b\\\"]\"]", "emails", "value eq \"a]b\\\"]\"", null)]
    [InlineData(UserSchema + ":name.givenName", "name", null, "givenName")]
    [InlineData("URN:ietf:params:scim:schemas:core:2.0:user:emails[type eq \"work\"].value", "emails", "type eq \"work\"", "value")]
    [InlineData(UserSchema, "", null, null)]
    [InlineData(Enterprise + ":department", Enterprise + ":department", null, null)]
    [InlineData(Enterprise + ":manager.value", Enterprise + ":manager.value", null, null)]
    [InlineData("urn:ietf:params:scim:schemas:core:2.0:Username", "urn:ietf:params:scim:schemas:core:2.0:Username", null, null)]
    public void A_path_names_an_attribute_with_or_without_its_schema(string text, string attribute, string? filter, string? subAttribute)
    {
        var path = ScimPath.Read(text);

        Assert.NotNull(path);
        Assert.Equal((attribute, filter, subAttribute), (path.Attribute, path.Filter, path.SubAttribute));
    }

    [Theory]
    [InlineData("")]
    [InlineData(" ")]
    [InlineData("user name")]
    [InlineData("1userName")]
    [InlineData("name.")]
    [InlineData(".familyName")]
    [InlineData("name.familyName.more")]
    [InlineData("emails[type eq \"work\"")]
    [InlineData("emails[type eq \"work].value")]
    [InlineData("emails[type eq \"work\\")]
    [InlineData("emails]")]
    [InlineData("emails[type eq \"work\"]value")]
    [InlineData(UserSchema + ":")]
    [InlineData(UserSchema + ":name.")]
    public void What_is_not_a_path_is_none(string text) => Assert.Null(ScimPath.Read(text));

    [Fact]
    public void A_filter_joins_conditions_with_and_in_any_case()
    {
        var id = Guid.CreateVersion7();

        var search = Search($"USERNAME EQ \"Ada@Contoso.test\" AND {UserSchema}:externalId eq \"a \\\"b\\\" and c\"  and  id eq \"{id}\"");

        Assert.Equal((id, "Ada@Contoso.test", "a \"b\" and c", null), (search!.Id, search.UserName, search.ExternalId, search.Email));
    }

    [Theory]
    [InlineData("emails.value eq \"ada@contoso.test\"")]
    [InlineData("emails eq \"ada@contoso.test\"")]
    [InlineData("emails[type eq \"work\"].value eq \"ada@contoso.test\"")]
    [InlineData("emails[type eq \"work\" and value eq \"ada@contoso.test\"]")]
    [InlineData("emails[value eq \"ada@contoso.test\" and primary eq true]")]
    public void A_filter_on_the_address_is_understood_in_each_form(string filter) => Assert.Equal("ada@contoso.test", Search(filter)!.Email);

    [Theory]
    [InlineData("id eq \"5171a35d82074e068ce2\"")]
    [InlineData("userName eq \"a\" and userName eq \"b\"")]
    [InlineData("externalId eq \"a\" and externalId eq \"A\"")]
    [InlineData("emails[type eq \"home\"].value eq \"ada@contoso.test\"")]
    [InlineData("emails[type eq \"other\" and value eq \"ada@contoso.test\"]")]
    [InlineData("emails.value eq \"a@contoso.test\" and emails.value eq \"b@contoso.test\"")]
    [InlineData("id eq \"nobody\" and userName eq \"a\"")]
    public void A_filter_that_no_one_can_match_finds_no_one(string filter) => Assert.Null(Search(filter));

    [Fact]
    public void The_same_condition_twice_is_one() => Assert.Equal("ADA", Search("userName eq \"ada\" and userName eq \"ADA\"")!.UserName);

    [Theory]
    // Empty: answered with everyone, a directory would take the first user for the one it looked for.
    [InlineData("")]
    [InlineData("  ")]
    [InlineData("userName")]
    [InlineData("userName eq")]
    [InlineData("userName eq ")]
    [InlineData("userName eq \"ada")]
    [InlineData("userName eq ada")]
    [InlineData("userName eq null")]
    [InlineData("userName eq true")]
    [InlineData("userName eq \"\\ud800\"")]
    [InlineData("userName eq\"ada\"")]
    [InlineData("userName sw \"ada\"")]
    [InlineData("userName ne \"ada\"")]
    [InlineData("userName pr")]
    [InlineData("userName eq \"ada\" or userName eq \"bob\"")]
    [InlineData("not (userName eq \"ada\")")]
    [InlineData("(userName eq \"ada\")")]
    [InlineData("userName eq \"ada\" and")]
    [InlineData("userName eq \"ada\" and ")]
    [InlineData("userName eq \"ada\"and id eq \"x\"")]
    [InlineData("userName eq \"ada\" userName eq \"ada\"")]
    [InlineData("active eq true")]
    [InlineData("name.familyName eq \"Lovelace\"")]
    [InlineData("displayName eq \"Ada\"")]
    [InlineData("userName.value eq \"ada\"")]
    [InlineData("userName[value eq \"ada\"]")]
    [InlineData("emails.type eq \"work\"")]
    [InlineData("emails[type eq \"work\"")]
    [InlineData("emails[type ne \"work\"].value eq \"ada@contoso.test\"")]
    [InlineData("emails[display eq \"Ada\"].value eq \"ada@contoso.test\"")]
    [InlineData("emails[emails[type eq \"work\"]]")]
    // One that can match no one, then one that isn't supported.
    [InlineData("id eq \"nobody\" and active eq true")]
    public void Any_other_filter_is_refused_without_its_value(string filter)
    {
        var (query, error) = ScimQuery.Read(Query(("filter", filter)));

        Assert.Null(query);
        Assert.Equal((400, "invalidFilter"), (error!.Status, error.Type));
        Assert.DoesNotContain("ada", error.Detail, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData(null, null, 1, 0, 100)]
    [InlineData("3", "2", 3, 2, 2)]
    [InlineData("0", "0", 1, 0, 0)]
    [InlineData("-5", "-1", 1, 0, 0)]
    [InlineData("1", "100000", 1, 0, 200)]
    [InlineData("2147483647", "1", 2147483647, 2147483646, 1)]
    public void Pages_start_at_1_and_hold_200_users_at_most(string? startIndex, string? count, int start, int skip, int take)
    {
        var (query, _) = ScimQuery.Read(Query(("startIndex", startIndex), ("count", count)));

        Assert.Equal((start, skip, take), (query!.StartIndex, query.Search!.Skip, query.Search.Take));
    }

    [Theory]
    [InlineData("startIndex", "one")]
    [InlineData("startIndex", "")]
    [InlineData("count", "1.5")]
    [InlineData("count", "99999999999")]
    public void A_page_that_is_not_a_number_is_refused(string name, string value) =>
        Assert.Equal("invalidValue", ScimQuery.Read(Query((name, value))).Error!.Type);

    [Fact]
    public void A_new_user_keeps_what_AuthServer_has_and_ignores_the_rest()
    {
        // Microsoft's example, with the attributes that Entra ID sends by default.
        var (user, error) = New("""
            {
              "schemas": ["urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
              "externalId": "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef",
              "userName": "Ada.L",
              "active": true,
              "emails": [{ "primary": true, "type": "work", "value": "ada@contoso.test" }],
              "meta": { "resourceType": "User" },
              "name": { "formatted": "Ada Lovelace", "familyName": "Lovelace", "givenName": "Ada" },
              "title": "Analyst", "phoneNumbers": [{ "type": "mobile", "value": "1" }], "password": "a password", "roles": [],
              "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User": { "department": "Engines" }
            }
            """);

        Assert.Null(error);
        Assert.Equal(new NewDirectoryUser("Ada.L", "ada@contoso.test", "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef", "Ada", "Lovelace", null, true), user);
    }

    [Theory]
    // The primary one, else the work one, else the first.
    [InlineData("""[{ "type": "work", "value": "w@a.test" }, { "type": "home", "value": "h@a.test", "primary": true }]""", "h@a.test")]
    [InlineData("""[{ "type": "home", "value": "h@a.test" }, { "type": "Work", "value": "w@a.test" }]""", "w@a.test")]
    [InlineData("""[{ "value": "f@a.test" }, { "type": "home", "value": "h@a.test" }]""", "f@a.test")]
    [InlineData("""[{ "type": "work", "value": "w@a.test" }, { "value": "h@a.test", "primary": "True" }]""", "h@a.test")]
    [InlineData("""{ "value": "o@a.test" }""", "o@a.test")]
    // None: the userName, which is an address.
    [InlineData("[]", "ada@contoso.test")]
    [InlineData("null", "ada@contoso.test")]
    [InlineData("""[{ "type": "work", "value": null }]""", "ada@contoso.test")]
    [InlineData("""[{ "type": "work", "value": "" }]""", "ada@contoso.test")]
    public void One_address_is_chosen(string emails, string expected) =>
        Assert.Equal(expected, New($$"""{ "userName": "ada@contoso.test", "emails": {{emails}} }""").User!.Email);

    [Theory]
    [InlineData("""{ }""", "userName")]
    [InlineData("""{ "userName": null }""", "userName")]
    [InlineData("""{ "userName": " " }""", "userName")]
    [InlineData("""{ "userName": 7 }""", "userName")]
    [InlineData("""{ "userName": "ada" }""", "emails")]
    [InlineData("""{ "userName": "ada", "emails": "ada@contoso.test" }""", "emails")]
    [InlineData("""{ "userName": "ada", "emails": ["ada@contoso.test"] }""", "emails")]
    [InlineData("""{ "userName": "ada", "emails": [{ "value": 7 }] }""", "emails")]
    [InlineData("""{ "userName": "ada@contoso.test", "active": "sometimes" }""", "active")]
    [InlineData("""{ "userName": "ada@contoso.test", "active": null }""", "active")]
    [InlineData("""{ "userName": "ada@contoso.test", "name": "Ada" }""", "name")]
    [InlineData("""{ "userName": "ada@contoso.test", "name": { "givenName": 7 } }""", "name.givenName")]
    [InlineData("""{ "userName": "ada@contoso.test", "externalId": 7 }""", "externalId")]
    [InlineData("""{ "userName": "ada@contoso.test", "preferredLanguage": 7 }""", "preferredLanguage")]
    public void A_value_that_does_not_fit_is_refused_by_its_attribute_and_never_quoted(string body, string attribute)
    {
        var (user, error) = New(body);

        Assert.Null(user);
        Assert.Equal((400, "invalidValue"), (error!.Status, error.Type));
        Assert.StartsWith($"{attribute}:", error.Detail);
        Assert.DoesNotContain("contoso", error.Detail);
    }

    [Theory]
    [InlineData("\"fr\"", "fr")]
    [InlineData("\" en-US \"", "en-US")]
    [InlineData("\"fr, en;q=0.8\"", null)]
    [InlineData("\"French\"", null)]
    [InlineData("null", "")]
    public void A_language_is_kept_when_it_is_a_tag(string sent, string? kept) =>
        Assert.Equal(kept, New($$"""{ "userName": "ada@contoso.test", "preferredLanguage": {{sent}} }""").User!.Language);

    [Fact]
    public void A_whole_user_clears_what_it_leaves_out_but_whether_they_are_active()
    {
        var (changes, _) = ScimUserReader.ReadWhole(Json("""{ "userName": "ada@contoso.test" }"""), Current(), IsAddress);

        Assert.Equal(new DirectoryChanges("ada@contoso.test", "ada@contoso.test", "", "", "", "", null), changes);
    }

    [Theory]
    // Entra ID's older form: capitals, and false as a text.
    [InlineData("""{ "op": "Replace", "path": "active", "value": "False" }""", false)]
    [InlineData("""{ "op": "replace", "path": "active", "value": false }""", false)]
    [InlineData("""{ "OP": "ADD", "Path": "Active", "Value": "true" }""", true)]
    // Okta's.
    [InlineData("""{ "op": "replace", "value": { "active": false } }""", false)]
    [InlineData("""{ "op": "replace", "value": { "id": "23a35c27-23d3-4c03-b4c5-6443c09e7173", "ACTIVE": true } }""", true)]
    [InlineData("""{ "op": "replace", "value": { "urn:ietf:params:scim:schemas:core:2.0:User": { "active": false } } }""", false)]
    [InlineData("""{ "op": "replace", "path": "urn:ietf:params:scim:schemas:core:2.0:User:active", "value": false }""", false)]
    public void Active_is_read_in_each_form(string operation, bool active) => Assert.Equal(new DirectoryChanges(Active: active), Patch(operation).Changes);

    [Fact]
    public void A_patch_changes_only_what_it_names_and_the_last_word_counts()
    {
        var (changes, _) = Patch(
            """{ "op": "Replace", "path": "displayName", "value": "Pvlo" }""",
            """{ "op": "Replace", "path": "emails[type eq \"work\"].value", "value": "new@contoso.test" }""",
            """{ "op": "Replace", "path": "name.givenName", "value": "First" }""",
            """{ "op": "replace", "value": { "name.givenName": "Second", "name": { "familyName": "Family" }, "nickName": "Babs" } }""",
            """{ "op": "Replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber", "value": "Eqpj" }""",
            """{ "op": "remove", "path": "externalId" }""");

        Assert.Equal(new DirectoryChanges(Email: "new@contoso.test", ExternalId: "", FirstName: "Second", LastName: "Family"), changes);
    }

    [Theory]
    [InlineData("""{ "op": "remove", "path": "name" }""", "", "")]
    [InlineData("""{ "op": "replace", "path": "name", "value": null }""", "", "")]
    [InlineData("""{ "op": "remove", "path": "name.givenName" }""", "", null)]
    [InlineData("""{ "op": "replace", "path": "name", "value": { "familyName": "King", "middleName": "B" } }""", null, "King")]
    [InlineData("""{ "op": "add", "path": "name.formatted", "value": "Ada King" }""", null, null)]
    public void Names_are_changed_apart_or_together(string operation, string? first, string? last) =>
        Assert.Equal(new DirectoryChanges(FirstName: first, LastName: last), Patch(operation).Changes);

    [Theory]
    [InlineData("""{ "op": "add", "path": "emails[type eq \"work\"].value", "value": "new@contoso.test" }""", "new@contoso.test")]
    [InlineData("""{ "op": "replace", "path": "emails[primary eq true].value", "value": "new@contoso.test" }""", "new@contoso.test")]
    [InlineData("""{ "op": "replace", "path": "emails[value eq \"ADA@contoso.test\"].value", "value": "new@contoso.test" }""", "new@contoso.test")]
    [InlineData("""{ "op": "replace", "path": "emails[type eq \"work\"]", "value": { "value": "new@contoso.test" } }""", "new@contoso.test")]
    [InlineData("""{ "op": "replace", "path": "emails", "value": [{ "value": "new@contoso.test" }] }""", "new@contoso.test")]
    [InlineData("""{ "op": "add", "path": "emails", "value": [{ "value": "new@contoso.test", "type": "work" }] }""", "new@contoso.test")]
    // Entra ID's other addresses (proxyAddresses): AuthServer keeps one.
    [InlineData("""{ "op": "add", "path": "emails", "value": [{ "value": "other@contoso.test", "type": "other" }] }""", null)]
    [InlineData("""{ "op": "replace", "path": "emails[type eq \"other\"].value", "value": "other@contoso.test" }""", null)]
    [InlineData("""{ "op": "remove", "path": "emails[type eq \"other\"]" }""", null)]
    [InlineData("""{ "op": "replace", "path": "emails[type eq \"work\"].type", "value": "home" }""", null)]
    // Removed: the userName, when it's an address.
    [InlineData("""{ "op": "remove", "path": "emails" }""", "name@contoso.test")]
    [InlineData("""{ "op": "replace", "path": "emails[type eq \"work\"].value", "value": null }""", "name@contoso.test")]
    public void The_address_changes_when_the_operation_means_it(string operation, string? email) =>
        Assert.Equal(email, Patch(operation, userName: "name@contoso.test").Changes!.Email);

    [Fact]
    public void A_removed_address_looks_at_the_userName_that_the_whole_request_leaves()
    {
        const string remove = """{ "op": "remove", "path": "emails[type eq \"work\"]" }""";
        const string rename = """{ "op": "replace", "path": "userName", "value": "later@contoso.test" }""";

        Assert.Equal("emails: an address is required, since userName isn't one.", Patch(remove, userName: "ada").Error!.Detail);
        Assert.Equal("later@contoso.test", Patch([remove, rename], "ada").Changes!.Email);
    }

    [Theory]
    [InlineData("""{ "op": "remove" }""", "noTarget")]
    [InlineData("""{ "op": "move", "path": "active" }""", "invalidSyntax")]
    [InlineData("""{ "path": "active", "value": true }""", "invalidSyntax")]
    [InlineData("""{ "op": 1, "path": "active", "value": true }""", "invalidSyntax")]
    [InlineData("\"active\"", "invalidSyntax")]
    [InlineData("""{ "op": "replace", "path": "user name", "value": "x" }""", "invalidPath")]
    [InlineData("""{ "op": "replace", "path": "", "value": { "active": true } }""", "invalidPath")]
    [InlineData("""{ "op": "replace", "path": 3, "value": true }""", "invalidPath")]
    [InlineData("""{ "op": "replace", "path": "emails[type sw \"w\"].value", "value": "x@contoso.test" }""", "invalidPath")]
    [InlineData("""{ "op": "replace", "path": "active[value eq true]", "value": true }""", "invalidPath")]
    [InlineData("""{ "op": "replace", "path": "userName.value", "value": "x" }""", "invalidPath")]
    [InlineData("""{ "op": "replace", "path": "id", "value": "x" }""", "mutability")]
    [InlineData("""{ "op": "remove", "path": "meta.created" }""", "mutability")]
    [InlineData("""{ "op": "remove", "path": "userName" }""", "mutability")]
    [InlineData("""{ "op": "replace", "path": "userName", "value": null }""", "invalidValue")]
    [InlineData("""{ "op": "replace", "path": "active" }""", "invalidValue")]
    [InlineData("""{ "op": "remove", "path": "active" }""", "invalidValue")]
    [InlineData("""{ "op": "replace", "value": true }""", "invalidValue")]
    [InlineData("""{ "op": "replace", "path": "name", "value": "Ada" }""", "invalidValue")]
    public void A_wrong_operation_refuses_the_whole_patch(string operation, string type)
    {
        var (changes, error) = Patch(["""{ "op": "replace", "path": "active", "value": false }""", operation], "ada@contoso.test");

        Assert.Null(changes);
        Assert.Equal((400, type), (error!.Status, error.Type));
    }

    [Theory]
    [InlineData("""{ }""")]
    [InlineData("""{ "Operations": [] }""")]
    [InlineData("""{ "Operations": { "op": "replace" } }""")]
    public void A_patch_without_operations_is_refused(string body) =>
        Assert.Equal("invalidSyntax", ScimUserReader.ReadPatch(Json(body), Current(), IsAddress).Error!.Type);

    [Theory]
    [InlineData("[]")]
    [InlineData("\"text\"")]
    [InlineData("{ \"userName\": ")]
    [InlineData("")]
    [InlineData("""{ "userName": "\ud800" }""")]
    [InlineData("""{ "\ud800": "x" }""")]
    [InlineData("""{ "a": [{ "b": "\udc00" }] }""")]
    public async Task A_body_that_cannot_be_read_is_refused_without_an_exception(string body)
    {
        var (_, error) = await ScimJson.ReadAsync(Request(body, "application/scim+json"), TestContext.Current.CancellationToken);

        Assert.Equal((400, "invalidSyntax"), (error!.Status, error.Type));
    }

    [Theory]
    [InlineData("application/scim+json", true)]
    [InlineData("application/scim+json; charset=utf-8", true)]
    [InlineData("application/json", true)]
    [InlineData("text/plain", false)]
    [InlineData(null, false)]
    public async Task A_body_is_scim_or_plain_json(string? contentType, bool read)
    {
        var (_, error) = await ScimJson.ReadAsync(Request("{}", contentType), TestContext.Current.CancellationToken);

        Assert.Equal(read ? null : 415, error?.Status);
    }

    [Theory]
    [InlineData("userName", null, "schemas id userName")]
    [InlineData("USERNAME, name.familyName,emails.value", null, "schemas id userName name emails")]
    [InlineData(UserSchema + ":active", null, "schemas id active")]
    [InlineData("title", null, "schemas id")]
    [InlineData(null, "name,emails,meta,id,schemas", "schemas id userName active")]
    [InlineData("active", "active", "schemas id active")]
    [InlineData(" ", "", "schemas id userName name emails active meta")]
    public void An_answer_holds_the_attributes_asked_for(string? attributes, string? excluded, string expected)
    {
        var user = Shown();

        var shown = ScimProjection.From(attributes, excluded)?.Apply(user) ?? user;

        Assert.Equal(expected.Split(' '), shown.Select(member => member.Key));
    }

    [Fact]
    public void Parts_of_an_attribute_can_be_asked_for_or_left_out()
    {
        var only = ScimProjection.From("name.familyName,emails.value", null)!.Apply(Shown());
        var without = ScimProjection.From(null, "name.familyName,emails.value")!.Apply(Shown());

        Assert.Equal("""{"familyName":"Lovelace"}""", only["name"]!.ToJsonString());
        Assert.Equal("""[{"value":"ada@contoso.test"}]""", only["emails"]!.ToJsonString());
        Assert.Equal("""{"givenName":"Ada"}""", without["name"]!.ToJsonString());
        Assert.Equal("""[{"type":"work","primary":true}]""", without["emails"]!.ToJsonString());
    }

    [Fact]
    public void What_holds_personal_data_prints_none()
    {
        object[] holders =
        [
            new NewDirectoryUser("ada", "ada@contoso.test"), new DirectoryChanges("ada"), new DirectorySearch(UserName: "ada"),
            new DirectoryQuery(null, (Client, "ada"), "ADA", 0, 1), ScimPath.Read("emails[value eq \"ada\"]")!, new ScimLiteral("ada", null),
            ScimCondition.ReadAll("userName eq \"ada\"")![0], ScimQuery.Read(Query(("filter", "userName eq \"ada\""))).Query!,
        ];

        Assert.All(holders, holder => Assert.DoesNotContain("ada", holder.ToString(), StringComparison.OrdinalIgnoreCase));
    }

    private static DirectorySearch? Search(string filter)
    {
        var (query, error) = ScimQuery.Read(Query(("filter", filter)));
        Assert.Null(error);
        return query!.Search;
    }

    private static (NewDirectoryUser? User, ScimError? Error) New(string body) => ScimUserReader.ReadNew(Json(body), IsAddress);

    private static (DirectoryChanges? Changes, ScimError? Error) Patch(params string[] operations) => Patch(operations, "ada@contoso.test");

    private static (DirectoryChanges? Changes, ScimError? Error) Patch(string operation, string userName) => Patch([operation], userName);

    private static (DirectoryChanges? Changes, ScimError? Error) Patch(string[] operations, string userName) =>
        ScimUserReader.ReadPatch(Json($$"""{ "Operations": [{{string.Join(',', operations)}}] }"""), Current(userName), IsAddress);

    private static bool IsAddress(string text) => text.Contains('@');

    private static DirectoryUser Current(string userName = "ada@contoso.test") => new(
        new User { Email = "ada@contoso.test", FirstName = "Ada", LastName = "Lovelace" }, new DirectoryLink { ClientId = Client, UserName = userName });

    private static JsonObject Shown() => new()
    {
        ["schemas"] = new JsonArray(UserSchema),
        ["id"] = "1",
        ["userName"] = "ada",
        ["name"] = new JsonObject { ["givenName"] = "Ada", ["familyName"] = "Lovelace" },
        ["emails"] = new JsonArray(new JsonObject { ["value"] = "ada@contoso.test", ["type"] = "work", ["primary"] = true }),
        ["active"] = true,
        ["meta"] = new JsonObject { ["resourceType"] = "User" },
    };

    private static JsonElement Json(string text) => JsonDocument.Parse(text).RootElement.Clone();

    private static QueryCollection Query(params (string Name, string? Value)[] parameters) =>
        new(parameters.Where(parameter => parameter.Value is not null)
            .ToDictionary(parameter => parameter.Name, parameter => new StringValues(parameter.Value)));

    private static HttpRequest Request(string body, string? contentType)
    {
        var request = new DefaultHttpContext().Request;
        request.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
        request.ContentType = contentType;
        return request;
    }
}
