using AuthServer.AspNetCore.Areas.Auth.Pages.Admin;
using AuthServer.Core.Clients;

namespace AuthServer.Tests;

public sealed class ClientValidationTests
{
    [Fact]
    public void A_client_needs_an_id_and_a_redirect_uri()
    {
        var errors = Validate(ClientType.Public, clientId: " ", redirectUris: []);

        Assert.Equal(["A client id is required.", "At least one redirect URI is required."], errors);
    }

    [Fact]
    public void Redirect_uris_must_be_absolute()
    {
        var errors = Validate(ClientType.Public, redirectUris: ["/callback"], postLogoutRedirectUris: ["signed-out"]);

        Assert.Equal(["'/callback' is not an absolute URI.", "'signed-out' is not an absolute URI."], errors);
    }

    [Theory]
    [InlineData("javascript:alert(document.domain)")]
    [InlineData("JavaScript:alert(1)")]
    [InlineData("data:text/html,<script>alert(1)</script>")]
    [InlineData("vbscript:msgbox(1)")]
    [InlineData("myapp:/callback")]
    public void Redirect_uris_can_t_run_script_or_use_a_scheme_without_an_owner(string uri)
    {
        var errors = Validate(ClientType.Public, redirectUris: [uri], postLogoutRedirectUris: [uri]);

        Assert.Equal(2, errors.Count);
        Assert.All(errors, error => Assert.EndsWith("must use https, http, or an app's own scheme with a dot in it, such as com.example.app:/callback.", error));
    }

    [Theory]
    [InlineData("https://app.example/callback")]
    [InlineData("http://localhost:5000/callback")]
    [InlineData("com.example.app:/callback")]
    public void Web_and_private_use_redirect_uris_are_accepted(string uri) =>
        Assert.Empty(Validate(ClientType.Public, redirectUris: [uri], postLogoutRedirectUris: [uri]));

    [Fact]
    public void A_valid_client_has_no_errors() =>
        Assert.Empty(Validate(ClientType.Confidential, postLogoutRedirectUris: ["https://app.example/"], homeUri: "https://app.example/"));

    [Fact]
    public void A_service_client_needs_no_redirect_uri() =>
        Assert.Empty(Validate(ClientType.Service, redirectUris: [], apiScopes: [AdminScopes.UsersManage, "orders"]));

    [Fact]
    public void A_service_client_has_no_redirect_uris_and_no_home_url()
    {
        var errors = Validate(ClientType.Service, redirectUris: ["https://app.example/callback"], homeUri: "https://app.example/");

        Assert.Equal(
            ["A service client signs no one in, so it has no redirect URIs.", "A service client signs no one in, so it has no home URL."],
            errors);
    }

    [Theory]
    [InlineData(ClientType.Public)]
    [InlineData(ClientType.Confidential)]
    public void Only_service_clients_may_have_admin_scopes(ClientType type) =>
        Assert.Equal(["Only service clients may call the admin API."], Validate(type, apiScopes: [AdminScopes.UsersRead]));

    [Theory]
    [InlineData(ClientType.Service, "0193f6a2-7c1e-7d4b-9a3f-2b6c8e1d4f50")]
    [InlineData(ClientType.Public, "{0193F6A2-7C1E-7D4B-9A3F-2B6C8E1D4F50}")]
    [InlineData(ClientType.Confidential, "0193f6a27c1e7d4b9a3f2b6c8e1d4f50")]
    [InlineData(ClientType.Api, "0193f6a2-7c1e-7d4b-9a3f-2b6c8e1d4f50")]
    public void A_client_id_can_t_be_a_guid_so_a_service_s_subject_never_matches_a_user_s(ClientType type, string clientId) =>
        Assert.Equal(
            ["A client id can't be a GUID: users' ids are, and a client's id can be the subject of its tokens."],
            Validate(type, clientId: clientId));

    [Fact]
    public void An_api_client_needs_only_its_id() =>
        Assert.Empty(Validate(ClientType.Api, clientId: "orders-api"));

    [Fact]
    public void An_api_client_signs_no_one_in_and_gets_no_tokens()
    {
        var errors = Validate(ClientType.Api, redirectUris: ["https://api.example/callback"], apiScopes: ["orders"], homeUri: "https://api.example/");

        Assert.Equal(
            ["An API client signs no one in, so it has no redirect URIs and no home URL.", "An API client gets no tokens, so it asks for no scopes."],
            errors);
    }

    [Fact]
    public void An_api_client_can_t_take_the_admin_api_s_name() =>
        Assert.Equal(
            [$"'{AdminScopes.Audience}' is the admin API: an API client can't use that id."],
            Validate(ClientType.Api, clientId: AdminScopes.Audience));

    [Fact]
    public void Unknown_admin_scopes_are_refused() =>
        Assert.Equal(
            ["'admin.everything' is not an admin API scope."],
            Validate(ClientType.Service, redirectUris: [], apiScopes: ["admin.everything"]));

    [Theory]
    [InlineData("javascript:alert(1)")]
    [InlineData("data:text/html,hello")]
    [InlineData("com.example.app:/home")]
    [InlineData("/home")]
    public void The_home_url_is_a_web_address(string homeUri) =>
        Assert.Equal([$"'{homeUri}' is not an http or https URL."], Validate(ClientType.Public, homeUri: homeUri));

    [Fact]
    public void Text_areas_are_split_into_trimmed_non_empty_lines() =>
        Assert.Equal(["https://a.example/cb", "https://b.example/cb"], TextLines.Split(" https://a.example/cb\r\n\r\nhttps://b.example/cb \n"));

    private static List<string> Validate(
        ClientType type,
        string? clientId = "app",
        IReadOnlyCollection<string>? redirectUris = null,
        IReadOnlyCollection<string>? postLogoutRedirectUris = null,
        IReadOnlyCollection<string>? apiScopes = null,
        string? homeUri = null) =>
        ClientService.Validate(
            type,
            clientId,
            redirectUris ?? (type is ClientType.Service or ClientType.Api ? [] : ["https://app.example/callback"]),
            postLogoutRedirectUris ?? [],
            apiScopes ?? [],
            homeUri);
}
