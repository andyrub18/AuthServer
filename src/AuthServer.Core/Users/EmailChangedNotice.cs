using System.Globalization;
using System.Net;
using AuthServer.Core.Email;

namespace AuthServer.Core.Users;

/// <summary>
/// The email that tells a user's old address that someone else changed it (ADR-0011). It names neither the new address, which may be
/// someone else's, nor who changed it, and holds no link: there's nothing to act on in it. English until step 4's templates.
/// </summary>
internal static class EmailChangedNotice
{
    /// <summary>The values of <c>user.updated</c>'s <c>notice</c> member: a contract, since products read events.</summary>
    internal const string Sent = "sent";
    internal const string Failed = "failed";
    internal const string None = "none";

    public static EmailMessage For(string oldAddress, string? tenantName, DateTimeOffset changedAt)
    {
        ArgumentException.ThrowIfNullOrEmpty(oldAddress);

        var account = string.IsNullOrWhiteSpace(tenantName) ? "your account" : $"your account at {tenantName}";
        var when = changedAt.UtcDateTime.ToString("yyyy-MM-dd HH:mm 'UTC'", CultureInfo.InvariantCulture);
        string[] lines =
        [
            $"The email address of {account} was changed on {when}.",
            "This address no longer signs you in to that account.",
            $"If you didn't expect this, contact whoever manages {account}.",
        ];

        return new EmailMessage(
            oldAddress,
            "Your email address was changed",
            HtmlBody: string.Concat(lines.Select(line => $"<p>{WebUtility.HtmlEncode(line)}</p>")),
            TextBody: string.Join(Environment.NewLine, lines));
    }
}
