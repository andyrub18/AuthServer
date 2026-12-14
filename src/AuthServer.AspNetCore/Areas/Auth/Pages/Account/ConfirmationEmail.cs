using System.Text.Encodings.Web;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Email;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

internal static class ConfirmationEmail
{
    /// <summary>Sends the user a link that confirms their email address. Earlier confirmation links stop working.</summary>
    public static async Task SendAsync(
        User user,
        ActionTokenService actionTokens,
        IEmailSender emailSender,
        IUrlHelper url,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        var token = await actionTokens.IssueAsync(user, ActionPurpose.EmailVerification, cancellationToken);
        var link = url.Page(
                "/Account/Action",
                pageHandler: null,
                values: new { area = AuthServerDefaults.Area, token },
                protocol: request.Scheme)
            ?? throw new InvalidOperationException("The confirmation link cannot be built.");

        await emailSender.SendAsync(
            new EmailMessage(
                user.Email!,
                "Confirm your email address",
                HtmlBody: $"<p>Confirm your email address by <a href=\"{HtmlEncoder.Default.Encode(link)}\">following this link</a>.</p>",
                TextBody: $"Confirm your email address by opening this link:{Environment.NewLine}{link}"),
            cancellationToken);
    }
}
