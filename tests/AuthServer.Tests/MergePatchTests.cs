using System.Text.Json;
using AuthServer.AspNetCore.AdminApi;
using AuthServer.Core.Clients;

namespace AuthServer.Tests;

/// <summary>The admin API's merge patches (ADR-0007): a member sent as null clears, a member left out stays.</summary>
public sealed class MergePatchTests
{
    [Fact]
    public void A_member_sent_as_null_is_present_and_a_member_left_out_is_not()
    {
        var patch = JsonSerializer.Deserialize<UserPatchRequest>("{\"lastName\":null,\"language\":\"fr\"}", AdminApiResults.Json)!;

        Assert.True(patch.Has(nameof(UserPatchRequest.LastName)));
        Assert.Null(patch.LastName);
        Assert.True(patch.Has(nameof(UserPatchRequest.Language)));
        Assert.Equal("fr", patch.Language);
        Assert.False(patch.Has(nameof(UserPatchRequest.FirstName)));
        Assert.False(patch.Has(nameof(UserPatchRequest.Email)));
    }

    [Theory]
    [InlineData("{\"emailVerified\":true}")]
    [InlineData("{\"present\":[\"Email\"]}")]
    public void An_unknown_member_is_refused(string json) =>
        Assert.Throws<JsonException>(() => JsonSerializer.Deserialize<UserPatchRequest>(json, AdminApiResults.Json));

    [Fact]
    public void An_empty_patch_changes_nothing()
    {
        var patch = JsonSerializer.Deserialize<ClientPatchRequest>("{}", AdminApiResults.Json)!;

        Assert.False(patch.Has(nameof(ClientPatchRequest.DisplayName)));
        Assert.False(patch.Has(nameof(ClientPatchRequest.Scopes)));
    }

    [Fact]
    public void Enums_are_read_by_their_snake_case_names()
    {
        var patch = JsonSerializer.Deserialize<TenantPatchRequest>("{\"status\":\"suspended\",\"signUp\":\"open\"}", AdminApiResults.Json)!;

        Assert.Equal((Core.Tenancy.TenantStatus.Suspended, Core.Tenancy.SignUpMode.Open), (patch.Status, patch.SignUp));
    }

    [Theory]
    [InlineData(new[] { "orders.read" }, false)]
    [InlineData(new[] { "orders.read", AdminScopes.UsersRead }, true)]
    [InlineData(new[] { "admin.anything" }, true)]
    public void A_client_with_any_admin_scope_is_out_of_the_admin_api_s_reach(string[] scopes, bool holds) =>
        Assert.Equal(holds, ClientService.HoldsAdminScope(scopes));
}
