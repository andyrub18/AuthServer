using AuthServer.Core.Email;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Users;

/// <summary>
/// The email that tells a user's old address that it was changed: by someone else (ADR-0011), or by the user through a link
/// (ADR-0014). It names neither the new address, which may be someone else's, nor who changed it, and holds no link: there's
/// nothing to act on in it: the <c>email_changed</c> message, which has no link.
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
    /// stranger the account exists. It goes in the user's language, in the tenant's look (ADR-0016). Best effort: the change stands
    /// if the email can't go, and a failure to compose or send it, a timeout included, is logged by the user's id and the
    /// exception's type alone, since a mail server's answer often quotes the address. Never throws, and takes no cancellation
    /// token: the change is already saved. Returns the <c>notice</c> value for the event.
    /// </summary>
    public static async Task<string> SendAsync(
        IEmailSender emailSender, EmailComposer composer, ILogger logger, User user, string? oldAddress, bool oldAddressVerified,
        DateTimeOffset changedAt)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (!oldAddressVerified || string.IsNullOrEmpty(oldAddress))
            return None;

        try
        {
            // Proven: the notice goes only to an address the user verified (ADR-0017). It has no names all the same: it warns
            // against someone who may have chosen them (ADR-0018).
            var recipient = EmailRecipient.For(user, oldAddress, addressProven: true);
            var message = await composer.ComposeAsync(
                EmailMessages.EmailChanged, recipient, changedAt: changedAt, cancellationToken: CancellationToken.None);
            await emailSender.SendAsync(message, CancellationToken.None);
            return Sent;
        }
        catch (Exception exception)
        {
            NotSent(logger, user.Id, exception.GetType().FullName ?? exception.GetType().Name);
            return Failed;
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The notice that user {UserId}'s email address changed couldn't be sent ({Error}).")]
    private static partial void NotSent(ILogger logger, Guid userId, string error);
}
