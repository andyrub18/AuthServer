using System.Text.Encodings.Web;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core;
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
    /// A link email that couldn't be sent (ADR-0013, ADR-0015). Every caller reads it and answers: the admin API with 503 and
    /// this code, the pages with their own text.
    /// </summary>
    public static readonly AdminError NotSent = new("email.not_sent", "The email couldn't be sent. Try again later.");

    /// <summary>
    /// Issues a link for the user and emails it. The link opens in <paramref name="tenant"/>, at the configured public origin, or
    /// else through this request's scheme and host.
    /// The user's earlier unused links with the same purpose stop working. If the email can't be sent, this deletes the new link,
    /// logs the failure by the user's id and returns <see cref="NotSent"/> (ADR-0013, ADR-0014, ADR-0015).
    /// </summary>
    public static async Task<AdminResult> SendAsync(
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
        var message = Compose(to, secret, Describe(purpose, tenant.DisplayName), tenant, request);
        return await DeliverAsync(message, purpose, user.Id, secret, actionTokens, emailSender, request, cancellationToken);
    }

    /// <summary>
    /// Issues a link that makes <paramref name="newEmail"/> the user's address, and emails it there (ADR-0014). A refused address
    /// (malformed, or the user's own) comes back as a failure and sends nothing. A failed email returns <see cref="NotSent"/>, as
    /// <see cref="SendAsync"/> does.
    /// </summary>
    public static async Task<AdminResult> SendEmailChangeAsync(
        User user,
        string? newEmail,
        CurrentTenant tenant,
        ActionTokenService actionTokens,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(tenant);
        var issued = await actionTokens.IssueEmailChangeAsync(user, newEmail, cancellationToken);
        if (!issued.Succeeded)
            return new AdminResult(issued.Errors) { Code = issued.Code };

        var message = Compose(newEmail!.Trim(), issued.Value!, DescribeEmailChange(tenant.DisplayName), tenant, request);
        return await DeliverAsync(message, ActionPurpose.EmailChange, user.Id, issued.Value!, actionTokens, emailSender, request, cancellationToken);
    }

    /// <summary>
    /// "Forgot password" (ADR-0014): issues the link in this request, with the reset's lifetime whatever its purpose, and hands its
    /// email to the background sender, so the answer's time doesn't depend on the mail server. A full queue deletes the link and
    /// logs it by the user's id. Never throws for a mail failure: the page's answer mustn't change.
    /// </summary>
    public static async Task QueueRequestedAsync(
        User user,
        CurrentTenant tenant,
        ActionPurpose purpose,
        ActionTokenService actionTokens,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(tenant);
        var to = user.Email ?? throw new InvalidOperationException("The user has no email address.");
        var queue = request.HttpContext.RequestServices.GetRequiredService<LinkEmailQueue>();
        var lifetime = request.HttpContext.RequestServices.GetRequiredService<IOptions<ActionTokenSettings>>().Value.PasswordResetLifetime;
        var secret = await actionTokens.IssueAsync(user, purpose, new ActionLinkOptions(Lifetime: lifetime), cancellationToken);
        var message = Compose(to, secret, DescribeRequested(purpose, tenant.DisplayName), tenant, request);

        if (!queue.TryEnqueue(new QueuedLinkEmail(tenant, user.Id, purpose, secret, message)))
        {
            await actionTokens.DiscardAsync(secret, CancellationToken.None);
            LinkNotQueued(LoggerOf(request), purpose, user.Id);
        }
    }

    // The secret goes only into the link: never into a log, an exception or a redirect.
    private static EmailMessage Compose(string to, string secret, (string Subject, string Text) texts, CurrentTenant tenant, HttpRequest request)
    {
        var publicOrigin = request.HttpContext.RequestServices.GetRequiredService<IOptions<AuthServerOptions>>().Value.PublicOrigin;
        var link = TenantPaths.PublicRoot(request, tenant.Slug, publicOrigin) + ActionPath + "?token=" + Uri.EscapeDataString(secret);
        var (subject, text) = texts;

        return new EmailMessage(
            to,
            subject,
            HtmlBody: $"<p>{HtmlEncoder.Default.Encode(text)}</p><p><a href=\"{HtmlEncoder.Default.Encode(link)}\">{HtmlEncoder.Default.Encode(subject)}</a></p>",
            TextBody: $"{text}{Environment.NewLine}{link}");
    }

    private static async Task<AdminResult> DeliverAsync(
        EmailMessage message,
        ActionPurpose purpose,
        Guid userId,
        string secret,
        ActionTokenService actionTokens,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        try
        {
            await emailSender.SendAsync(message, cancellationToken);
            return AdminResult.Success();
        }
        catch (Exception exception) when (exception is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            // ADR-0013: a mail server's answer quotes the address, so this log carries the exception's type alone, and the sender's
            // exception goes no further. A sender's own timeout counts as a failure; the caller going away doesn't, and passes
            // through as a cancellation (ADR-0015).
            LinkNotSent(LoggerOf(request), purpose, userId, ErrorOf(exception));

            // ADR-0014: nobody holds the link's secret, and an unsent link mustn't hold back the next request through the interval.
            await actionTokens.DiscardAsync(secret, CancellationToken.None);
            return AdminResult.Failure(NotSent);
        }
    }

    /// <summary>The exception's type alone, by its full name: MailKit and the BCL each have an <c>AuthenticationException</c>.</summary>
    internal static string ErrorOf(Exception exception) => exception.GetType().FullName ?? exception.GetType().Name;

    private static ILogger LoggerOf(HttpRequest request) =>
        request.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger(typeof(ActionEmail));

    [LoggerMessage(Level = LogLevel.Warning, Message = "The {Purpose} link for user {UserId} couldn't be sent ({Error}).")]
    internal static partial void LinkNotSent(ILogger logger, ActionPurpose purpose, Guid userId, string error);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The {Purpose} link for user {UserId} wasn't sent: the queue of emails to send is full.")]
    private static partial void LinkNotQueued(ILogger logger, ActionPurpose purpose, Guid userId);

    // Links that administrators, clients and registration send.
    private static (string Subject, string Text) Describe(ActionPurpose purpose, string tenantName) => purpose switch
    {
        // Anyone can register with an address they don't hold: its owner is told what to do with a link they didn't ask for.
        ActionPurpose.EmailVerification => (
            "Confirm your email address",
            $"Confirm your email address for your account at {tenantName} through this link. If you have no account there, ignore this email:"),
        ActionPurpose.Invitation => (
            "Set up your account",
            $"An account was created for you at {tenantName}. Set it up by choosing a password, through this link:"),
        ActionPurpose.PasswordReset => (
            "Set a new password",
            $"Choose a new password for your account at {tenantName} through this link. If you didn't expect this email, ignore it:"),
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    // Links that someone asked for with "forgot password": whoever asked may not be the account's owner.
    private static (string Subject, string Text) DescribeRequested(ActionPurpose purpose, string tenantName) => purpose switch
    {
        ActionPurpose.PasswordReset => (
            "Set a new password",
            $"Someone asked to set a new password for your account at {tenantName}. Choose one through this link. If it wasn't you, ignore this email: your password stays as it is."),
        ActionPurpose.Invitation => (
            "Set a password",
            $"Someone asked to set a password for your account at {tenantName}. Choose one through this link, which also confirms this email address. If it wasn't you, ignore this email."),
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    // The new address may belong to someone who never asked: say what the link does, and that ignoring it changes nothing.
    private static (string Subject, string Text) DescribeEmailChange(string tenantName) => (
        "Confirm your new email address",
        $"Someone asked to make this the email address of their account at {tenantName}. Confirm it through this link. If it wasn't you, ignore this email: nothing changes.");
}
