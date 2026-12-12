using AuthServer.AspNetCore.Areas.Auth.Pages.Admin;
using AuthServer.Core.Clients;

namespace AuthServer.Tests;

public sealed class ClientValidationTests
{
    [Fact]
    public void A_client_needs_an_id_and_a_redirect_uri()
    {
        var errors = ClientService.Validate(clientId: " ", redirectUris: [], postLogoutRedirectUris: []);

        Assert.Equal(["A client id is required.", "At least one redirect URI is required."], errors);
    }

    [Fact]
    public void Redirect_uris_must_be_absolute()
    {
        var errors = ClientService.Validate("app", redirectUris: ["/callback"], postLogoutRedirectUris: ["signed-out"]);

        Assert.Equal(["'/callback' is not an absolute URI.", "'signed-out' is not an absolute URI."], errors);
    }

    [Fact]
    public void A_valid_client_has_no_errors() =>
        Assert.Empty(ClientService.Validate("app", ["https://app.example/callback"], ["https://app.example/"]));

    [Fact]
    public void Text_areas_are_split_into_trimmed_non_empty_lines() =>
        Assert.Equal(["https://a.example/cb", "https://b.example/cb"], TextLines.Split(" https://a.example/cb\r\n\r\nhttps://b.example/cb \n"));
}
