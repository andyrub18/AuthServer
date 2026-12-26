using System.Security.Claims;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Protocol;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Tests;

public sealed class ClaimDestinationsTests
{
    private static readonly string[] BothTokens = [Destinations.AccessToken, Destinations.IdentityToken];

    [Fact]
    public void Subject_goes_into_both_tokens() =>
        Assert.Equal(BothTokens, ClaimDestinations.For(ClaimOf(Claims.Subject)));

    [Theory]
    [InlineData(Claims.AuthenticationTime)]
    [InlineData(ServerSessions.SessionIdClaim)]
    [InlineData(Claims.AuthenticationMethodReference)]
    public void Session_claims_go_only_into_the_identity_token(string claimType) =>
        Assert.Equal([Destinations.IdentityToken], ClaimDestinations.For(ClaimOf(claimType, Scopes.Email, Scopes.Profile)));

    [Theory]
    [InlineData(Claims.Email, Scopes.Email)]
    [InlineData(Claims.EmailVerified, Scopes.Email)]
    [InlineData(Claims.Name, Scopes.Profile)]
    [InlineData(Claims.GivenName, Scopes.Profile)]
    [InlineData(Claims.FamilyName, Scopes.Profile)]
    [InlineData(Claims.PreferredUsername, Scopes.Profile)]
    public void Identity_claims_are_issued_only_with_their_scope(string claimType, string scope)
    {
        Assert.Empty(ClaimDestinations.For(ClaimOf(claimType)));
        Assert.Equal(BothTokens, ClaimDestinations.For(ClaimOf(claimType, scope)));
    }

    [Theory]
    [InlineData(UserClaims.SecurityStamp)]
    [InlineData("anything_else")]
    public void Other_claims_never_leave_the_server(string claimType) =>
        Assert.Empty(ClaimDestinations.For(ClaimOf(claimType, Scopes.Email, Scopes.Profile)));

    private static Claim ClaimOf(string type, params string[] grantedScopes)
    {
        var identity = new ClaimsIdentity();
        identity.SetScopes(grantedScopes);
        identity.AddClaim(new Claim(type, "value"));
        return identity.FindFirst(type)!;
    }
}
