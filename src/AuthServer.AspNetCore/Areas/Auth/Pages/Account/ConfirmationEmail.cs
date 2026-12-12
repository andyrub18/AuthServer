using System.Text;
using System.Text.Encodings.Web;
using AuthServer.Core.Email;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.WebUtilities;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Account;

internal static class ConfirmationEmail
{
    public static async Task SendAsync(
        User user,
        UserManager<User> userManager,
        IEmailSender emailSender,
        IUrlHelper url,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        var token = await userManager.GenerateEmailConfirmationTokenAsync(user);
        var code = WebEncoders.Base64UrlEncode(Encoding.UTF8.GetBytes(token));
        var link = url.Page(
                "/Account/ConfirmEmail",
                pageHandler: null,
                values: new { area = AuthServerDefaults.Area, userId = user.Id, code },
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
