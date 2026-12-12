using System.Security.Claims;
using AuthServer.AspNetCore.Protocol;

namespace AuthServer.Tests;

public sealed class AuthenticationTimeTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 12, 10, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Without_max_age_a_session_is_never_too_old() =>
        Assert.False(AuthenticationTime.IsTooOld(authenticationTime: null, maxAgeSeconds: null, Now));

    [Fact]
    public void With_max_age_an_unknown_authentication_time_is_too_old() =>
        Assert.True(AuthenticationTime.IsTooOld(authenticationTime: null, maxAgeSeconds: 60, Now));

    [Theory]
    [InlineData(59, false)]
    [InlineData(61, true)]
    public void A_session_older_than_max_age_is_too_old(int secondsAgo, bool expected) =>
        Assert.Equal(expected, AuthenticationTime.IsTooOld(Now.AddSeconds(-secondsAgo), maxAgeSeconds: 60, Now));

    [Fact]
    public void The_claim_round_trips()
    {
        var principal = new ClaimsPrincipal(new ClaimsIdentity([AuthenticationTime.CreateClaim(Now)]));
        Assert.Equal(Now, AuthenticationTime.Get(principal));
    }
}
