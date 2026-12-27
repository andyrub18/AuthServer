using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;

namespace AuthServer.Tests;

public sealed class SessionServiceTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 14, 10, 0, 0, TimeSpan.Zero);

    // Unused for an hour, and 10 hours at most.
    private static readonly Lifetimes Limits = Lifetimes.InEffect(tenant: null, new LifetimeSettings
    {
        SessionIdle = TimeSpan.FromHours(1),
        SessionMax = TimeSpan.FromHours(10),
    });

    [Theory]
    [InlineData(30, 5, 55)] // Used 5 minutes ago: its last use counts.
    [InlineData(595, 0, 5)] // In use, but opened almost 10 hours ago: its sign-in counts.
    [InlineData(599, 59, 1)] // Both at once.
    public void A_session_ends_at_the_earlier_of_its_unused_limit_and_its_maximum(int openedMinutesAgo, int usedMinutesAgo, int minutesLeft)
    {
        var session = SessionOf(opened: Now.AddMinutes(-openedMinutesAgo), lastSeen: Now.AddMinutes(-usedMinutesAgo));
        var end = Now.AddMinutes(minutesLeft);

        Assert.Equal(end, SessionService.EndOf(session, Limits));
        Assert.True(IsLive(session, end.AddTicks(-10)));
        Assert.False(IsLive(session, end));
    }

    [Theory]
    [InlineData(59, false)]
    [InlineData(60, true)]
    [InlineData(3600, true)]
    public void A_session_is_touched_at_most_once_a_minute(int secondsSinceLastSeen, bool expected) =>
        Assert.Equal(expected, SessionService.NeedsTouch(SessionOf(Now.AddHours(-2), Now.AddSeconds(-secondsSinceLastSeen)), Now));

    private static bool IsLive(Session session, DateTimeOffset now) => SessionService.IsLive(session, SessionService.CutoffsAt(now, Limits));

    private static Session SessionOf(DateTimeOffset opened, DateTimeOffset lastSeen) => new()
    {
        UserId = Guid.CreateVersion7(),
        CreatedAt = opened,
        LastSeenAt = lastSeen,
    };
}
