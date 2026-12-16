using System.Text.Encodings.Web;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Identity;

/// <summary>Sends the emailed links of ADR-0003: one email per link, with what it does and where it leads.</summary>
internal static partial class ActionEmail
{
    /// <summary>The page every link opens, under its tenant's root.</summary>
    internal const string ActionPath = "/Auth/Account/Action";

    /// <summary>
    /// Issues a link for the user and emails it. The link opens in <paramref name="tenant"/>, at the configured public origin, or
    /// else through this request's scheme and host.
    /// The user's earlier unused links with the same purpose stop working. If the email can't be sent, this logs it by the user's id
    /// and throws <see cref="EmailNotSentException"/> (ADR-0013); the new link stays issued, unsent.
    /// </summary>
    public static async Task SendAsync(
        User user,
        CurrentTenant tenant,
        ActionPurpose purpose,
        ActionLinkOptions? options,
        ActionTokenService actionTokens,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(tenant);
        var to = user.Email ?? throw new InvalidOperationException("The user has no email address.");
        var secret = await actionTokens.IssueAsync(user, purpose, options, cancellationToken);

        // The secret goes only into the link: never into a log, an exception or a redirect.
        var publicOrigin = request.HttpContext.RequestServices.GetRequiredService<IOptions<AuthServerOptions>>().Value.PublicOrigin;
        var link = TenantPaths.PublicRoot(request, tenant.Slug, publicOrigin) + ActionPath + "?token=" + Uri.EscapeDataString(secret);
        var (subject, text) = Describe(purpose, tenant.DisplayName);

        var message = new EmailMessage(
            to,
            subject,
            HtmlBody: $"<p>{HtmlEncoder.Default.Encode(text)}</p><p><a href=\"{HtmlEncoder.Default.Encode(link)}\">{HtmlEncoder.Default.Encode(subject)}</a></p>",
            TextBody: $"{text}{Environment.NewLine}{link}");
        try
        {
            await emailSender.SendAsync(message, cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // ADR-0013: a mail server's answer quotes the address, so neither this log nor the exception that follows carries it,
            // nor the sender's exception itself. A sender's own timeout counts as a failure; the caller going away doesn't.
            var logger = request.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ActionEmail));
            var error = exception.GetType().FullName ?? exception.GetType().Name;
            LinkNotSent(logger, purpose, user.Id, error);
            throw new EmailNotSentException(purpose, user.Id, error);
        }
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The {Purpose} link for user {UserId} couldn't be sent ({Error}).")]
    private static partial void LinkNotSent(ILogger logger, ActionPurpose purpose, Guid userId, string error);

    private static (string Subject, string Text) Describe(ActionPurpose purpose, string tenantName) => purpose switch
    {
        ActionPurpose.EmailVerification => ("Confirm your email address", "Confirm your email address by opening this link:"),
        ActionPurpose.Invitation => (
            "Set up your account",
            $"An account was created for you at {tenantName}. Set it up by choosing a password, through this link:"),
        ActionPurpose.PasswordReset => (
            "Set a new password",
            $"Choose a new password for your account at {tenantName} through this link. If you didn't expect this email, ignore it:"),
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };
}
