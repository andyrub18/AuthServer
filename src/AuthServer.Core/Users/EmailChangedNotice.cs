using System.Globalization;
using System.Net;
using AuthServer.Core.Email;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Users;

/// <summary>
/// The email that tells a user's old address that it was changed: by someone else (ADR-0011), or by the user through a link
/// (ADR-0014). It names neither the new address, which may be someone else's, nor who changed it, and holds no link: there's
/// nothing to act on in it. English until step 4's templates.
/// </summary>
internal static partial class EmailChangedNotice
{
    /// <summary>
    /// The values of the <c>notice</c> member of <c>user.updated</c> and <c>user.email_changed</c>: a contract, since products read
    /// events.
    /// </summary>
    internal const string Sent = "sent";
    internal const string Failed = "failed";
    internal const string None = "none";

    /// <summary>
    /// Tells the old address, when it was verified: an unverified one may not be the user's, and an email there would tell a
    /// stranger the account exists. Best effort: the change stands if the email can't go, and the sender's own failures, a timeout
    /// included, are logged by the user's id and the exception's type alone, since a mail server's answer often quotes the address.
    /// Never throws, and takes no cancellation token: the change is already saved. Returns the <c>notice</c> value for the event.
    /// </summary>
    public static async Task<string> SendAsync(
        IEmailSender emailSender, ILogger logger, Guid userId, string? oldAddress, bool oldAddressVerified, string? tenantName,
        DateTimeOffset changedAt)
    {
        if (!oldAddressVerified || string.IsNullOrEmpty(oldAddress))
            return None;

        try
        {
            await emailSender.SendAsync(For(oldAddress, tenantName, changedAt), CancellationToken.None);
            return Sent;
        }
        catch (Exception exception)
        {
            NotSent(logger, userId, exception.GetType().FullName ?? exception.GetType().Name);
            return Failed;
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The notice that user {UserId}'s email address changed couldn't be sent ({Error}).")]
    private static partial void NotSent(ILogger logger, Guid userId, string error);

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
