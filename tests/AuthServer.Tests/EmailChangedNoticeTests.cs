using AuthServer.Core.Users;

namespace AuthServer.Tests;

/// <summary>The notice to an old address (ADR-0011): what changed and when, in UTC; never the new address, who changed it, or a link.</summary>
public sealed class EmailChangedNoticeTests
{
    [Fact]
    public void It_goes_to_the_old_address_and_says_when_in_utc()
    {
        var notice = EmailChangedNotice.For("old@example.test", "Acme", new DateTimeOffset(2026, 12, 15, 10, 30, 0, TimeSpan.FromHours(2)));

        Assert.Equal(("old@example.test", "Your email address was changed"), (notice.To, notice.Subject));
        Assert.Equal(
            string.Join(Environment.NewLine,
                "The email address of your account at Acme was changed on 2026-12-15 08:30 UTC.",
                "This address no longer signs you in to that account.",
                "If you didn't expect this, contact whoever manages your account at Acme."),
            notice.TextBody);
    }

    [Fact]
    public void The_tenant_s_name_is_encoded_in_the_html_body()
    {
        var notice = EmailChangedNotice.For("old@example.test", "<b>Acme & Co</b>", DateTimeOffset.UnixEpoch);

        Assert.Contains("your account at &lt;b&gt;Acme &amp; Co&lt;/b&gt; was changed", notice.HtmlBody);
        Assert.DoesNotContain("<b>", notice.HtmlBody);
    }

    [Fact]
    public void Without_a_tenant_name_it_speaks_of_the_account_alone()
    {
        var notice = EmailChangedNotice.For("old@example.test", null, DateTimeOffset.UnixEpoch);

        Assert.StartsWith("The email address of your account was changed on 1970-01-01 00:00 UTC.", notice.TextBody);
    }
}
