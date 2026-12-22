using System.Security.Claims;
using AuthServer.AspNetCore.Protocol;
using Microsoft.IdentityModel.JsonWebTokens;

namespace AuthServer.Tests;

/// <summary>ADR-0021: <c>amr</c>, one claim per method in the session cookie, one JSON array in tokens.</summary>
public sealed class AuthenticationMethodsTests
{
    [Fact]
    public void Tokens_get_one_JSON_array_even_for_one_method()
    {
        var identity = new ClaimsIdentity("test");

        AuthenticationMethods.SetOn(identity, ["pwd"]);

        var claim = Assert.Single(identity.FindAll("amr"));
        Assert.Equal((JsonClaimValueTypes.JsonArray, "[\"pwd\"]"), (claim.ValueType, claim.Value));
    }

    [Fact]
    public void The_methods_read_the_same_from_a_session_cookie_and_from_a_token()
    {
        var cookie = new ClaimsIdentity(AuthenticationMethods.ClaimsFor(AuthenticationMethods.PasswordAndCode), "cookie");
        var token = new ClaimsIdentity("token");
        AuthenticationMethods.SetOn(token, AuthenticationMethods.PasswordAndCode);

        Assert.Equal(["pwd", "otp", "mfa"], AuthenticationMethods.Of(new ClaimsPrincipal(cookie)));
        Assert.Equal(["pwd", "otp", "mfa"], AuthenticationMethods.Of(new ClaimsPrincipal(token)));
        Assert.True(AuthenticationMethods.IncludeSecondFactor(new ClaimsPrincipal(token)));
    }

    [Fact]
    public void A_password_alone_is_no_second_factor()
    {
        var cookie = new ClaimsIdentity(AuthenticationMethods.ClaimsFor(["pwd"]), "cookie");

        Assert.False(AuthenticationMethods.IncludeSecondFactor(new ClaimsPrincipal(cookie)));
        Assert.False(AuthenticationMethods.IncludeSecondFactor(null));
    }
}
