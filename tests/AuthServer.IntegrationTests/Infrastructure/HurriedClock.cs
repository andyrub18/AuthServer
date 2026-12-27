namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// The real time, with timers of a minute or more ringing after 200 ms: what the server does every hour happens at once. For a second
/// server of a test's own (<c>AddSingleton&lt;TimeProvider&gt;</c>), never the shared one.
/// </summary>
public sealed class HurriedClock : TimeProvider
{
    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period) =>
        base.CreateTimer(callback, state, Hurry(dueTime), Hurry(period));

    private static TimeSpan Hurry(TimeSpan time) => time >= TimeSpan.FromMinutes(1) ? TimeSpan.FromMilliseconds(200) : time;
}
