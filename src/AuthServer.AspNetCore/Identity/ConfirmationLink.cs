using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.Identity;

internal enum ConfirmationLinkOutcome
{
    Sent,

    /// <summary>The last one is too recent: it's in their email.</summary>
    SentBefore,

    /// <summary>Their directory gave the address, and nobody has proven it (ADR-0033): only an administrator or a back end sends a link there.</summary>
    AdministratorSends,

    NotSent,
}

/// <summary>
/// A new confirmation link for someone who just proved who they are, and whose address isn't confirmed (ADR-0014): with the right
/// password, their passkey, or their identity provider. Once per interval. Only they see the answer, a mail failure included, so it
/// tells nothing about which accounts exist.
/// </summary>
internal static class ConfirmationLink
{
    public static async Task<ConfirmationLinkOutcome> RequestAsync(
        User user, CurrentTenant tenant, ActionTokenService actionTokens, EmailComposer emailComposer, IEmailSender emailSender, AuditService audit,
        HttpRequest request, CancellationToken cancellationToken)
    {
        if (!await actionTokens.MayRequestAsync(user, ActionPurpose.EmailVerification, cancellationToken))
            return await actionTokens.WaitsForAdministratorAsync(user, cancellationToken)
                ? ConfirmationLinkOutcome.AdministratorSends
                : ConfirmationLinkOutcome.SentBefore;

        // The link is the user's own doing (ADR-0006).
        audit.Identify(AuditActor.User(user.Id));
        var sent = await ActionEmail.SendAsync(
            user, tenant, ActionPurpose.EmailVerification, options: null, actionTokens, emailComposer, emailSender, request, cancellationToken);
        return sent.Succeeded ? ConfirmationLinkOutcome.Sent : ConfirmationLinkOutcome.NotSent;
    }
}
