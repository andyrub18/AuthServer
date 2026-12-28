using AuthServer.AspNetCore.Areas.Auth.Pages.Account;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.AspNetCore.Endpoints;

/// <summary>
/// <c>/connect/upstream/{id}/callback</c>: a connection's identity provider sends the browser back here (ADR-0030). It writes no page:
/// signed in or not, the browser goes on to one, which speaks the person's language.
/// </summary>
internal sealed class UpstreamCallbackEndpoint(
    ConnectionService connections,
    UpstreamProvider provider,
    ExternalLoginService externalLogins,
    AuthServerSignInManager signInManager,
    UserManager<User> userManager,
    RequestLimits limits,
    ActionTokenService actionTokens,
    EmailComposer emailComposer,
    IEmailSender emailSender,
    ITenantContext tenantContext,
    AuditService audit)
{
    /// <summary>The <c>error</c> of an event about a provider that couldn't be called.</summary>
    private const string UnreachableError = "unreachable";

    public static Task<IResult> HandleAsync(Guid id, HttpContext context, UpstreamCallbackEndpoint endpoint) => endpoint.HandleAsync(id, context);

    private async Task<IResult> HandleAsync(Guid id, HttpContext context)
    {
        // The URL holds the provider's code.
        context.Response.Headers.CacheControl = "no-store";
        if (await connections.FindAsync(id, context.RequestAborted) is not { } connection)
            return Results.NotFound();

        // ADR-0023: before anything is checked, and before the provider is called.
        using var turn = await limits.EnterProviderAnswerAsync();
        if (turn.IsRefused)
            return ToSignIn(context, SignInProblem.TooManyAttempts, returnUrl: null);
        if (!connection.Enabled)
            return ToSignIn(context, SignInProblem.Refused, returnUrl: null);

        var result = await provider.ReceiveAsync(connection);
        if (result is { Outcome: UpstreamOutcome.Accepted, Journey: { } journey, Answer: { } answer })
        {
            return journey.LinkSessionId is { } sessionId
                ? await LinkAsync(context, connection, answer, sessionId)
                : await SignInAsync(context, connection, answer, journey, turn);
        }

        // Someone who changed their mind, and a provider that is down, are nobody's guess.
        if (result.Outcome is UpstreamOutcome.Refused)
            turn.CountFailure();
        var problem = result.Outcome switch
        {
            UpstreamOutcome.Denied => SignInProblem.Denied,
            UpstreamOutcome.Unreachable => SignInProblem.Unreachable,
            _ => SignInProblem.Refused,
        };
        if (result.Journey?.LinkSessionId is not null)
            return ToExternalLogins(context, problem: problem);

        await signInManager.RecordProviderRefusalAsync(
            connection.Id, AuditReasons.ProviderRefused, error: result.Outcome is UpstreamOutcome.Unreachable ? UnreachableError : result.Error);
        return ToSignIn(context, problem, result.Journey?.ReturnUrl);
    }

    private async Task<IResult> SignInAsync(
        HttpContext context, ConnectionDetails connection, UpstreamAnswer answer, UpstreamJourney journey, LimitedTurn turn)
    {
        var signIn = await signInManager.SignInWithProviderAsync(connection, answer, journey.IsPersistent);
        switch (signIn.Outcome)
        {
            case ProviderOutcome.Succeeded:
                return Results.LocalRedirect(journey.ReturnUrl ?? Path(context, AuthServerDefaults.HomePath));
            case ProviderOutcome.SecondStep:
                return Results.LocalRedirect(Path(context, AuthServerDefaults.LoginCodePath, ReturnTo(journey.ReturnUrl)));
        }

        // The provider vouched for them: as after the right password, what's left is their address.
        if (signIn is { Refusal: AuditReasons.EmailUnconfirmed, User: { } user })
        {
            var sent = await ConfirmationLink.RequestAsync(
                user, tenantContext.Current!, actionTokens, emailComposer, emailSender, audit, context.Request, context.RequestAborted);
            return ToSignIn(context, sent switch
            {
                ConfirmationLinkOutcome.Sent => SignInProblem.ConfirmationSent,
                ConfirmationLinkOutcome.SentBefore => SignInProblem.ConfirmationInEmail,
                ConfirmationLinkOutcome.AdministratorSends => SignInProblem.AskAdministrator,
                _ => SignInProblem.ConfirmationNotSent,
            }, journey.ReturnUrl);
        }

        turn.CountFailure();
        return ToSignIn(context, signIn.Refusal == AuditReasons.NoAccount ? SignInProblem.NoAccount : SignInProblem.Refused, journey.ReturnUrl);
    }

    // An administrator links their own account. They typed their password in the session that the state names: only that session, still
    // alive, finishes it. A password changed since ended it, unless it was changed right here.
    private async Task<IResult> LinkAsync(HttpContext context, ConnectionDetails connection, UpstreamAnswer answer, Guid sessionId)
    {
        var session = await context.AuthenticateAsync(AuthServerDefaults.AuthenticationScheme);
        if (session.Principal is not { } principal || ServerSessions.SessionId(principal) != sessionId
            || principal.FindFirst(userManager.Options.ClaimsIdentity.SecurityStampClaimType)?.Value is not { } stamp
            || await userManager.GetUserAsync(principal) is not { } user)
            return ToExternalLogins(context, problem: SignInProblem.Refused);

        audit.Identify(AuditActor.User(user.Id));
        return await externalLogins.LinkOwnAsync(user, connection, answer.Identity.Subject, stamp) switch
        {
            ExternalLoginAddition.Added => ToExternalLogins(context, done: ExternalLoginsModel.Added),
            ExternalLoginAddition.AlreadyLinked => ToExternalLogins(context, problem: ExternalLoginsModel.AlreadyLinked),
            _ => ToExternalLogins(context, problem: SignInProblem.Refused),
        };
    }

    private static IResult ToSignIn(HttpContext context, string problem, string? returnUrl) =>
        Results.LocalRedirect(Path(context, AuthServerDefaults.LoginPath, ReturnTo(returnUrl).Add("problem", problem)));

    private static IResult ToExternalLogins(HttpContext context, string? done = null, string? problem = null) =>
        Results.LocalRedirect(Path(context, AuthServerDefaults.ExternalLoginsPath, done is null ? QueryString.Create("problem", problem!) : QueryString.Create("done", done)));

    private static QueryString ReturnTo(string? returnUrl) => returnUrl is null ? QueryString.Empty : QueryString.Create("ReturnUrl", returnUrl);

    private static string Path(HttpContext context, string page, QueryString query = default) => context.Request.PathBase + page + query;
}
