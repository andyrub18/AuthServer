using AuthServer.Core.Email;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Users;

/// <summary>
/// The emails that tell a user what happened to their account: <c>email_changed</c>, to the old address, when it was changed by
/// someone else (ADR-0011) or by the user through a link (ADR-0014), <c>passkey_added</c> (ADR-0026), and <c>external_login_added</c>
/// (ADR-0030). They name neither the new address, which may be someone else's, nor the passkey, nor the provider, nor who did it, and hold no link: they warn against someone who may have
/// chosen what they'd say.
/// </summary>
internal static partial class AccountNotice
{
    /// <summary>
    /// The values of the <c>notice</c> member of <c>user.updated</c>, <c>user.email_changed</c>, <c>user.passkey_added</c> and
    /// <c>user.external_login_added</c>: a contract, since products read events.
    /// </summary>
    internal const string Sent = "sent";
    internal const string Failed = "failed";
    internal const string None = "none";

    /// <summary>
    /// Sends <paramref name="message"/> to <paramref name="address"/>, when it was verified: an unverified one may not be the user's,
    /// and an email there would tell a stranger the account exists. It goes in the user's language, in the tenant's look (ADR-0016).
    /// Best effort: the change stands if the email can't go, and a failure to compose or send it, a timeout included, is logged by the
    /// user's id and the exception's type alone, since a mail server's answer often quotes the address. Never throws, and takes no
    /// cancellation token: the change is already saved. Returns the <c>notice</c> value for the event.
    /// </summary>
    public static async Task<string> SendAsync(
        IEmailSender emailSender, EmailComposer composer, ILogger logger, string message, User user, string? address, bool addressVerified,
        DateTimeOffset changedAt)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (!addressVerified || string.IsNullOrEmpty(address))
            return None;

        try
        {
            // Proven: the notice goes only to an address the user verified (ADR-0017). It has no names all the same: it warns
            // against someone who may have chosen them (ADR-0018).
            var recipient = EmailRecipient.For(user, address, addressProven: true);
            var email = await composer.ComposeAsync(message, recipient, changedAt: changedAt, cancellationToken: CancellationToken.None);
            await emailSender.SendAsync(email, CancellationToken.None);
            return Sent;
        }
        catch (Exception exception)
        {
            NotSent(logger, message, user.Id, exception.GetType().FullName ?? exception.GetType().Name);
            return Failed;
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The notice {Notice} to user {UserId} couldn't be sent ({Error}).")]
    private static partial void NotSent(ILogger logger, string notice, Guid userId, string error);
}
