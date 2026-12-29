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
/// signed in or not, the browser goes on to one, which speaks the person's language. A SAML provider's answer is posted next to it, to
/// <c>/acs</c>, and comes here once it's checked (ADR-0034).
/// </summary>
internal sealed class UpstreamCallbackEndpoint(
    ConnectionService connections,
    UpstreamProvider provider,
    SamlProvider saml,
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

    public static Task<IResult> HandleAsync(Guid id, HttpContext context, UpstreamCallbackEndpoint endpoint) =>
        endpoint.HandleCallbackAsync(id, context);

    /// <summary><c>/connect/upstream/{id}/acs</c>, where a SAML provider has the browser post its answer.</summary>
    public static Task<IResult> HandlePostAsync(Guid id, HttpContext context, UpstreamCallbackEndpoint endpoint) =>
        endpoint.HandlePostAsync(id, context);

    private Task<IResult> HandleCallbackAsync(Guid id, HttpContext context) =>
        HandleAsync(id, context, connection => connection.Kind is not ConnectionKind.Ldap, limits.EnterProviderAnswerAsync, (connection, turn) => FinishAsync(context, connection, turn));

    private async Task<IResult> HandlePostAsync(Guid id, HttpContext context)
    {
        // Read before the turn: whoever sends it slowly would hold one of their address's places meanwhile.
        var form = await saml.ReadFormAsync();
        return await HandleAsync(
            id, context, connection => connection.Kind is ConnectionKind.Saml, () => limits.EnterSignInAsync(normalizedEmail: null),
            (connection, turn) => ReceivePostAsync(context, connection, form, turn));
    }

    private async Task<IResult> HandleAsync(
        Guid id, HttpContext context, Func<ConnectionDetails, bool> applies, Func<Task<LimitedTurn>> enter,
        Func<ConnectionDetails, LimitedTurn, Task<IResult>> answer)
    {
        // The URL holds the provider's code, or the form its answer.
        context.Response.Headers.CacheControl = "no-store";
        if (await connections.FindAsync(id, context.RequestAborted) is not { } connection || !applies(connection))
            return Results.NotFound();

        // ADR-0023: before anything is checked, and before the provider is called.
        using var turn = await enter();
        if (turn.IsRefused)
            return ToSignIn(context, SignInProblem.TooManyAttempts, returnUrl: null);
        return connection.Enabled ? await answer(connection, turn) : ToSignIn(context, SignInProblem.Refused, returnUrl: null);
    }

    // The post comes from the provider's site, so the browser leaves the session's cookie out. A right answer goes on to the callback, where
    // the cookie is back.
    private async Task<IResult> ReceivePostAsync(HttpContext context, ConnectionDetails connection, SamlPost? form, LimitedTurn turn)
    {
        var (next, refusal) = saml.Receive(connection, form);
        return refusal is null ? Results.LocalRedirect(next!) : await RefuseAsync(context, connection, refusal, turn);
    }

    private async Task<IResult> FinishAsync(HttpContext context, ConnectionDetails connection, LimitedTurn turn)
    {
        var result = await provider.ReceiveAsync(connection);
        if (result is { Outcome: UpstreamOutcome.Accepted, Journey: { } journey, Answer: { } answer })
        {
            return journey.LinkSessionId is { } sessionId
                ? await LinkAsync(context, connection, answer, sessionId)
                : await SignInAsync(context, connection, answer, journey, turn);
        }

        return await RefuseAsync(context, connection, result, turn);
    }

    private async Task<IResult> RefuseAsync(HttpContext context, ConnectionDetails connection, UpstreamResult result, LimitedTurn turn)
    {
        // A provider that is down is nobody's doing. Someone who gave up there counts: anyone can write that answer, and each one leaves
        // an event.
        if (result.Outcome is not UpstreamOutcome.Unreachable)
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
