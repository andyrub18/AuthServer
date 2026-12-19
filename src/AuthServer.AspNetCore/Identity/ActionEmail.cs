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
    /// else through this request's scheme and host. <paramref name="actionTokens"/> and <paramref name="emailComposer"/> come from
    /// a scope of that tenant: the email is in its look, from its templates (ADR-0016), even when the request is another tenant's.
    /// A composer of another tenant is a bug: it throws before any link is issued. The user's earlier unused links with the same
    /// purpose stop working. If the email can't be sent, this deletes the new link,
    /// logs the failure by the user's id and returns <see cref="NotSent"/> (ADR-0013, ADR-0014, ADR-0015).
    /// </summary>
    public static async Task<AdminResult> SendAsync(
        User user,
        CurrentTenant tenant,
        ActionPurpose purpose,
        ActionLinkOptions? options,
        ActionTokenService actionTokens,
        EmailComposer emailComposer,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        return await SendLinkAsync(
            user, tenant, purpose, MessageFor(purpose), options, lifetimeOf: purpose, actionTokens, emailComposer, emailSender, request,
            cancellationToken);
    }

    /// <summary>
    /// Registration's link (ADR-0019): it confirms the address and sets the password, so only whoever holds the inbox ever sets
    /// one. Its purpose is an invitation's, its lifetime <see cref="ActionTokenSettings.EmailVerificationLifetime"/>, and its email
    /// the <see cref="EmailMessages.Registration"/> message. A failed email returns <see cref="NotSent"/>, as
    /// <see cref="SendAsync"/> does.
    /// </summary>
    public static async Task<AdminResult> SendRegistrationAsync(
        User user,
        CurrentTenant tenant,
        ActionTokenService actionTokens,
        EmailComposer emailComposer,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        return await SendLinkAsync(
            user, tenant, ActionPurpose.Invitation, EmailMessages.Registration, options: null, lifetimeOf: ActionPurpose.EmailVerification,
            actionTokens, emailComposer, emailSender, request, cancellationToken);
    }

    // The link lasts as long as a link of lifetimeOf does, unless the options say otherwise.
    private static async Task<AdminResult> SendLinkAsync(
        User user,
        CurrentTenant tenant,
        ActionPurpose purpose,
        string message,
        ActionLinkOptions? options,
        ActionPurpose lifetimeOf,
        ActionTokenService actionTokens,
        EmailComposer emailComposer,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(emailComposer);

        // Whatever can fail before the link is issued, since issuing it ends the user's earlier one.
        EnsureComposesFor(tenant, emailComposer);
        var (recipient, lifetime) = (EmailRecipient.For(user), actionTokens.LifetimeOf(lifetimeOf, options));

        var secret = await actionTokens.IssueAsync(user, purpose, (options ?? new ActionLinkOptions()) with { Lifetime = lifetime }, cancellationToken);
        var email = await ComposeAsync(message, recipient, secret, lifetime, tenant, actionTokens, emailComposer, request, cancellationToken);
        return await DeliverAsync(email, purpose, user.Id, secret, actionTokens, emailSender, request, cancellationToken);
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
        EmailComposer emailComposer,
        IEmailSender emailSender,
        HttpRequest request,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(tenant);
        ArgumentNullException.ThrowIfNull(emailComposer);

        EnsureComposesFor(tenant, emailComposer);
        var issued = await actionTokens.IssueEmailChangeAsync(user, newEmail, cancellationToken);
        if (!issued.Succeeded)
            return new AdminResult(issued.Errors) { Code = issued.Code };

        // The new address isn't proven until its link is used (ADR-0017).
        var recipient = EmailRecipient.For(user, newEmail!.Trim(), addressProven: false);
        var message = await ComposeAsync(EmailMessages.EmailChange, recipient, issued.Value!,
            actionTokens.LifetimeOf(ActionPurpose.EmailChange), tenant, actionTokens, emailComposer, request, cancellationToken);
        return await DeliverAsync(message, ActionPurpose.EmailChange, user.Id, issued.Value!, actionTokens, emailSender, request, cancellationToken);
    }

    /// <summary>
    /// "Forgot password" (ADR-0014): issues the link in this request, with the reset's lifetime whatever its purpose, and hands its
    /// email to the background sender, which composes it in the tenant's scope and sends it, so the answer's time doesn't depend
    /// on the mail server or on the email's templates. A full queue deletes the link and logs it by the user's id. Never throws for
    /// a mail failure: the page's answer mustn't change.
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
        var queue = request.HttpContext.RequestServices.GetRequiredService<LinkEmailQueue>();
        var lifetime = request.HttpContext.RequestServices.GetRequiredService<IOptions<ActionTokenSettings>>().Value.PasswordResetLifetime;
        var secret = await actionTokens.IssueAsync(user, purpose, new ActionLinkOptions(Lifetime: lifetime), cancellationToken);

        var email = new QueuedLinkEmail(tenant, user.Id, purpose, secret, RequestedMessageFor(purpose), EmailRecipient.For(user),
            LinkFor(secret, tenant, request), lifetime);
        if (!queue.TryEnqueue(email))
        {
            await actionTokens.DiscardAsync(secret, CancellationToken.None);
            LinkNotQueued(LoggerOf(request), purpose, user.Id);
        }
    }

    // A link and its email never cross tenants: the email is composed in the link's own tenant, in its look (ADR-0016).
    private static void EnsureComposesFor(CurrentTenant tenant, EmailComposer emailComposer)
    {
        if (emailComposer.TenantId != tenant.Id)
            throw new InvalidOperationException($"The email of a link in tenant {tenant.Id} would be composed in another tenant.");
    }

    // The email is in the recipient's language. A link whose email couldn't be composed is deleted, since nobody holds its secret.
    private static async Task<EmailMessage> ComposeAsync(
        string message, EmailRecipient recipient, string secret, TimeSpan lifetime, CurrentTenant tenant, ActionTokenService actionTokens,
        EmailComposer emailComposer, HttpRequest request, CancellationToken cancellationToken)
    {
        try
        {
            return await emailComposer.ComposeAsync(message, recipient, LinkFor(secret, tenant, request), lifetime, cancellationToken: cancellationToken);
        }
        catch
        {
            await actionTokens.DiscardAsync(secret, CancellationToken.None);
            throw;
        }
    }

    // The secret goes only into the link: never into a log, an exception or a redirect.
    private static string LinkFor(string secret, CurrentTenant tenant, HttpRequest request)
    {
        var publicOrigin = request.HttpContext.RequestServices.GetRequiredService<IOptions<AuthServerOptions>>().Value.PublicOrigin;
        return TenantPaths.PublicRoot(request, tenant.Slug, publicOrigin) + ActionPath + "?token=" + Uri.EscapeDataString(secret);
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

    // Links that administrators and clients send. Registration's has a message of its own (SendRegistrationAsync).
    private static string MessageFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => EmailMessages.EmailVerification,
        ActionPurpose.Invitation => EmailMessages.Invitation,
        ActionPurpose.PasswordReset => EmailMessages.PasswordReset,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    // Links that someone asked for with "forgot password": whoever asked may not be the account's owner, which their texts say.
    private static string RequestedMessageFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.PasswordReset => EmailMessages.PasswordResetRequested,
        ActionPurpose.Invitation => EmailMessages.AccountSetupRequested,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };
}
