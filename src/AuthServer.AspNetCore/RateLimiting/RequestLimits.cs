using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Threading.RateLimiting;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.RateLimiting;

/// <summary>
/// ADR-0023's limits, applied to the current request. A refusal sets the response's status to 429 and its <c>Retry-After</c>, and the
/// first one per limit, key, tenant and window is recorded as <c>request.limited</c>; the caller only writes the answer's body.
/// </summary>
internal sealed partial class RequestLimits(
    RateLimits limits,
    IHttpContextAccessor accessor,
    ITenantContext tenants,
    AuditService audit,
    IOptions<ForwardedHeadersOptions> forwardedHeaders,
    ILogger<RequestLimits> logger)
{
    // A full queue moves on as fast as passwords are checked.
    private static readonly TimeSpan FullQueueRetry = TimeSpan.FromSeconds(5);

    private HttpContext Context => accessor.HttpContext ?? throw new InvalidOperationException("Limits apply to a request.");

    /// <summary>
    /// Before a sign-in's password or code is checked: waits for one of the client address's places, and refuses when the address has
    /// no failures left, or the typed email address no attempts. The failures are looked at again once the wait ends, so attempts sent
    /// at once get past the budget by no more than the places, and what got past is paid back first (<see cref="RateLimits.Budget"/>).
    /// Nothing is read from the database while waiting. A request never enters twice: with every place held, it would wait on itself.
    /// </summary>
    /// <param name="normalizedEmail">
    /// What was typed, normalized as Identity does, whether or not it has an account. Null for a code, and for a SAML provider's answer, whose
    /// signature takes a place as a password does (ADR-0034).
    /// </param>
    public Task<LimitedTurn> EnterSignInAsync(string? normalizedEmail) => EnterSignInAsync(normalizedEmail, atDirectory: false);

    /// <summary>
    /// As <see cref="EnterSignInAsync(string?)"/>, before a tenant's directory is asked about a password (ADR-0035), with as many places of
    /// their own: a directory that is slow or down must not hold those of the passwords that are checked here, the administrators' among them.
    /// </summary>
    public Task<LimitedTurn> EnterDirectorySignInAsync(string? normalizedEmail) => EnterSignInAsync(normalizedEmail, atDirectory: true);

    private async Task<LimitedTurn> EnterSignInAsync(string? normalizedEmail, bool atDirectory)
    {
        // Nobody proved who they are, whoever the browser is signed in as (ADR-0006).
        var actor = AuditActor.Anonymous;
        var ip = AddressKey(limits.FailedSignIns.IsOn || limits.HasPlaces);
        if (ip is not null && limits.FailedSignIns.IsSpent(ip))
            return await RefuseTurnAsync(limits.FailedSignIns, ip, actor);

        var turn = await EnterCheckAsync(ip, actor, atDirectory);
        if (turn.IsRefused)
            return turn;

        if (ip is not null && limits.FailedSignIns.IsSpent(ip))
        {
            turn.Dispose();
            return await RefuseTurnAsync(limits.FailedSignIns, ip, actor);
        }

        if (normalizedEmail is not null && EmailKey(normalizedEmail) is var email && !limits.SignIns.TryTake(email))
        {
            turn.Dispose();
            return await RefuseTurnAsync(limits.SignIns, email, actor);
        }

        return turn;
    }

    /// <summary>
    /// Before an identity provider's answer is checked (ADR-0030): refuses when the address has no failures left, and counts a refused
    /// answer as the others. It takes no place: nothing slow is computed here, and the provider may take its time. An answer that is posted,
    /// a SAML provider's, goes through <see cref="EnterSignInAsync"/>.
    /// </summary>
    public async Task<LimitedTurn> EnterProviderAnswerAsync()
    {
        if (AddressKey(limits.FailedSignIns.IsOn) is not { } ip)
            return new LimitedTurn(null, null);

        return limits.FailedSignIns.IsSpent(ip)
            ? await RefuseTurnAsync(limits.FailedSignIns, ip, AuditActor.Anonymous)
            : new LimitedTurn(null, () => limits.FailedSignIns.TryTake(ip));
    }

    /// <summary>
    /// Before a signed-in user's password is checked again: waits for a place and nothing more. The check needs a session, and lockout
    /// counts it.
    /// </summary>
    public Task<LimitedTurn> EnterCheckAsync() => EnterCheckAsync(AddressKey(limits.HasPlaces), actor: null);

    /// <summary>
    /// Whether to record that a connection's directory couldn't be used: once for each IP address and 15 minutes. No budget is taken from
    /// for it, since an office whose directory is down would lose its other sign-ins, so anyone could write events without end.
    /// </summary>
    public bool IsFirstUnreachable(Guid connectionId) => limits.IsFirstRefusal(
        "unreachable", $"{connectionId}/{ClientIp.KeyOf(Context.Connection.RemoteIpAddress)}", tenants.Current?.Id);

    /// <summary>Whether this address may send another form that may send an email: "forgot password", registration.</summary>
    public async Task<bool> MayAskForEmailAsync()
    {
        if (AddressKey(limits.EmailRequests.IsOn) is not { } ip || limits.EmailRequests.TryTake(ip))
            return true;

        await RefuseAsync(limits.EmailRequests.Code, ip, limits.EmailRequests.RetryAfter, AuditActor.Anonymous);
        return false;
    }

    /// <summary>Whether a service client, already authenticated, may make another request.</summary>
    public async Task<bool> MayServeClientAsync(string clientId)
    {
        var key = $"{tenants.Current?.Id}/{clientId}";
        if (limits.ClientRequests.TryTake(key))
            return true;

        await RefuseAsync(
            limits.ClientRequests.Code, key, limits.ClientRequests.RetryAfter, AuditActor.Client(clientId), AuditSubject.Client(clientId));
        return false;
    }

    private async Task<LimitedTurn> EnterCheckAsync(string? ip, AuditActor? actor, bool atDirectory = false)
    {
        if (ip is null)
            return new LimitedTurn(null, null);

        var place = await limits.TakePlaceAsync(ip, atDirectory, Context.RequestAborted);
        if (place is { IsAcquired: false })
        {
            place.Dispose();
            await RefuseAsync(AuditReasons.ChecksAtOnce, ip, FullQueueRetry, actor);
            return LimitedTurn.Refused;
        }

        return new LimitedTurn(place, () => limits.FailedSignIns.TryTake(ip));
    }

    private async Task<LimitedTurn> RefuseTurnAsync(RateLimits.Budget budget, string key, AuditActor actor)
    {
        await RefuseAsync(budget.Code, key, budget.RetryAfter, actor);
        return LimitedTurn.Refused;
    }

    private async Task RefuseAsync(string limit, string key, TimeSpan retryAfter, AuditActor? actor, AuditSubject? subject = null)
    {
        var response = Context.Response;
        response.StatusCode = StatusCodes.Status429TooManyRequests;
        response.Headers.RetryAfter = Math.Max(1, (long)Math.Ceiling(retryAfter.TotalSeconds)).ToString(CultureInfo.InvariantCulture);

        // The event's own column holds the IP address. Never the email address: the limit's name says what was counted.
        if (limits.IsFirstRefusal(limit, key, tenants.Current?.Id))
            await audit.RecordAsync(new AuditRecord(AuditActions.RequestLimited, subject, limit, Actor: actor));
    }

    private string? AddressKey(bool isOn)
    {
        if (!isOn)
            return null;

        var context = Context;
        var key = ClientIp.KeyOf(context.Connection.RemoteIpAddress);

        if (key is null)
        {
            if (limits.IsFirstWithoutAddress())
                LogNoAddress(logger);
        }
        else if (IsProxysAddress(context) && limits.IsFirstBehindUnnamedProxy())
        {
            LogUnnamedProxy(logger);
        }

        return key;
    }

    // The middleware takes out of X-Forwarded-For what it applies, and leaves X-Original-For. An address left there says that the
    // request's own may be a proxy's: none was applied, or the last one applied is a proxy the host app names, so there's one more
    // in a row than it allows for. Any other leftover says nothing: a client may have written it, and an outer proxy that no one
    // named looks the same.
    private bool IsProxysAddress(HttpContext context)
    {
        var headers = context.Request.Headers;
        if (!headers.ContainsKey("X-Forwarded-For"))
            return false;
        return !headers.ContainsKey("X-Original-For")
            || (ClientIp.Of(context) is { } address
                && (forwardedHeaders.Value.KnownProxies.Contains(address)
                    || forwardedHeaders.Value.KnownIPNetworks.Any(network => network.Contains(address))));
    }

    // Hashed so that a key's size doesn't depend on what was typed, and no address sits in the counters. Not a secret's hash.
    private string EmailKey(string normalizedEmail) =>
        $"{tenants.Current?.Id}/{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(normalizedEmail)))}";

    [LoggerMessage(LogLevel.Warning,
        "A request came with an X-Forwarded-For header that wasn't applied, or not whole. If proxies stand in front of this server, name " +
        "each in ForwardedHeaders:KnownProxies or KnownNetworks, and set ForwardedHeaders:ForwardLimit to how many a request passes " +
        "through, never more: until then all of their users share one address, and one budget of failed sign-ins.")]
    private static partial void LogUnnamedProxy(ILogger logger);

    [LoggerMessage(LogLevel.Warning,
        "A request has no IP address (a Unix socket, for example), so the limits per IP address don't apply to it.")]
    private static partial void LogNoAddress(ILogger logger);
}

/// <summary>A password or code check's turn: dispose it once the check is done, and count its failure before.</summary>
internal sealed class LimitedTurn(RateLimitLease? place, Action? countFailure) : IDisposable
{
    public static LimitedTurn Refused { get; } = new(null, null) { IsRefused = true };

    /// <summary>Refused: check nothing, and answer that there were too many attempts. The response's status is set.</summary>
    public bool IsRefused { get; private init; }

    /// <summary>The sign-in failed: one failure less for its IP address.</summary>
    public void CountFailure() => countFailure?.Invoke();

    public void Dispose() => place?.Dispose();
}
