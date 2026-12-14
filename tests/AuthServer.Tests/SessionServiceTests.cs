using AuthServer.Core.Sessions;

namespace AuthServer.Tests;

public sealed class SessionServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 10, 0, 0, TimeSpan.Zero);
    private static readonly Guid UserId = Guid.CreateVersion7();

    [Fact]
    public void A_session_is_live_for_its_user_until_it_expires()
    {
        var session = SessionOf(UserId, lastSeen: Now.AddMinutes(-5), expires: Now.AddSeconds(1));

        Assert.True(SessionService.IsLive(session, UserId, Now));
        Assert.False(SessionService.IsLive(session, UserId, Now.AddSeconds(1)));
    }

    [Fact]
    public void Another_user_s_session_is_never_live() =>
        Assert.False(SessionService.IsLive(SessionOf(Guid.CreateVersion7(), Now, Now.AddHours(1)), UserId, Now));

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    [InlineData(3600, true)]
    public void A_session_is_touched_at_most_once_a_minute(int secondsSinceLastSeen, bool expected) =>
        Assert.Equal(expected, SessionService.NeedsTouch(SessionOf(UserId, Now.AddSeconds(-secondsSinceLastSeen), Now.AddHours(1)), Now));

    private static Session SessionOf(Guid userId, DateTimeOffset lastSeen, DateTimeOffset expires) => new()
    {
        UserId = userId,
        CreatedAt = lastSeen,
        LastSeenAt = lastSeen,
        ExpiresAt = expires,
    };
}
