namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>The real clock, moved ahead: for a second server of a test's own (<c>AddSingleton&lt;TimeProvider&gt;</c>), never the shared one.</summary>
public sealed class MovedClock : TimeProvider
{
    public TimeSpan Ahead { get; set; }

    public override DateTimeOffset GetUtcNow() => System.GetUtcNow() + Ahead;
}
