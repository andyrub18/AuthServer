using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MediaTypeHeaderValue = Microsoft.Net.Http.Headers.MediaTypeHeaderValue;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>A SAML answer as a browser posted it, with nothing checked.</summary>
internal sealed record SamlPost(string Response, string RelayState)
{
    /// <summary>Nothing of it: an answer is personal.</summary>
    public override string ToString() => nameof(SamlPost);
}

/// <summary>
/// Sends a browser to a connection's SAML provider and takes its answer (ADR-0034), in three steps. <see cref="Send"/> leaves a cookie in
/// the browser. The provider has the browser post its answer, which <see cref="Receive"/> checks in full: a browser sends such a post,
/// from another site, without the session's cookie. So what the answer said waits in a second cookie, for the redirect to our own callback
/// where <see cref="TakeAsync"/> gives it, once.
/// </summary>
/// <remarks><see cref="SamlProtocol"/> does what's SAML's. No provider is ever called from here.</remarks>
internal sealed partial class SamlProvider(
    IHttpContextAccessor accessor,
    IAnsweredRequestStore answered,
    IDataProtectionProvider dataProtection,
    ITenantContext tenants,
    IOptions<AuthServerOptions> settings,
    TimeProvider timeProvider,
    ILogger<SamlProvider> logger)
{
    /// <summary>The callback's query parameter that names the request whose answer waits. It's no secret: the cookie is.</summary>
    internal const string RequestParameter = "request";

    /// <summary>The form and the answer in it, in bytes and in characters.</summary>
    private const int MaxBodySize = SamlProtocol.MaxLength;

    /// <summary>How long a checked answer waits: the time of one redirect.</summary>
    private static readonly TimeSpan Redirect = TimeSpan.FromMinutes(1);

    /// <summary>Longer than any cookie that names the request, whatever the servers' clocks say.</summary>
    private static readonly TimeSpan KeptAsAnswered = TimeSpan.FromHours(1);

    // SAML's own words for a person who gave up, or whom the provider refused.
    private static readonly HashSet<string> Denials = new(StringComparer.Ordinal) { "AuthnFailed", "RequestDenied" };

    // An app's own request can make the journey longer than one cookie holds.
    private static readonly ChunkingCookieManager Cookies = new() { ThrowForPartialCookies = false };

    private HttpContext Context => accessor.HttpContext ?? throw new InvalidOperationException("A provider signs in a browser.");

    /// <summary>Sends the browser to the provider: the response is written.</summary>
    /// <param name="fresh">An app asked for a sign-in now, not one from before: the provider is asked for the same.</param>
    public void Send(ConnectionDetails connection, UpstreamJourney journey, bool fresh)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(journey);

        // 128 bits: the id also names what only this browser holds.
        var requestId = "_" + Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(16));
        Keep(Waiting.Journey, connection, new Kept(requestId, timeProvider.GetUtcNow(), journey));
        Context.Response.Redirect(SamlProtocol.SignInAddress(connection, Ours(connection), requestId, fresh));
    }

    /// <summary>
    /// Checks the answer that this request posted. Gives the address of our own to go on to when it's right, else what became of it.
    /// </summary>
    /// <param name="form">From <see cref="ReadFormAsync"/>.</param>
    public (string? Next, UpstreamResult? Refusal) Receive(ConnectionDetails connection, SamlPost? form)
    {
        ArgumentNullException.ThrowIfNull(connection);

        // Before any XML is read: a form of a reasonable size, from a browser that waits for the answer it names.
        if (form is not var (posted, requestId))
            return (null, Refuse(connection, null, "NotAnAnswer"));
        // A provider's own portal posts one that nobody here asked for, with a RelayState of its own or none.
        if (Restore(Waiting.Journey, connection, requestId) is not { } asked)
            return (null, Refuse(connection, null, "NotAsked"));

        // A browser gives its cookie once, right answer or not.
        Forget(Waiting.Journey, connection, requestId);
        var now = timeProvider.GetUtcNow();
        var reading = SamlProtocol.Read(connection, Ours(connection), posted, requestId, now);
        if (reading.Assertion is not { } assertion)
            return (null, Refuse(connection, asked.Journey, reading.Refusal!, reading.Status));
        if (SamlClaims.Read(connection, assertion) is not { } answer)
            return (null, Refuse(connection, asked.Journey, "NoSubject"));

        Keep(Waiting.Answer, connection, new Kept(requestId, now, asked.Journey, answer));
        return (Context.Request.PathBase + SamlAddresses.Path(connection.Id) + "/callback" + QueryString.Create(RequestParameter, requestId), null);
    }

    /// <summary>Gives the checked answer that this browser holds, once for the whole installation.</summary>
    public async Task<UpstreamResult> TakeAsync(ConnectionDetails connection)
    {
        ArgumentNullException.ThrowIfNull(connection);

        if (Context.Request.Query[RequestParameter] is not [{ } requestId]
            || Restore(Waiting.Answer, connection, requestId) is not { Answer: { } answer } kept)
            return Refuse(connection, null, "NoAnswerWaiting");

        Forget(Waiting.Answer, connection, requestId);
        var now = timeProvider.GetUtcNow();
        if (!await answered.AddAsync(requestId, now + KeptAsAnswered, now, Context.RequestAborted))
            return Refuse(connection, kept.Journey, "AnsweredBefore");

        // The connection as it is now: its domains may have changed since the answer was checked.
        var identity = answer.Identity with { TrustedEmail = UpstreamClaims.Trusted(connection, answer.Identity.TrustedEmail) };
        return new UpstreamResult(UpstreamOutcome.Accepted, kept.Journey, answer with { Identity = identity });
    }

    private UpstreamResult Refuse(ConnectionDetails connection, UpstreamJourney? journey, string reason, string? status = null)
    {
        if (status is not null && Denials.Contains(status))
            return new UpstreamResult(UpstreamOutcome.Denied, journey, Error: status);

        LogRefused(logger, connection.Id, status ?? reason);
        return new UpstreamResult(UpstreamOutcome.Refused, journey, Error: status);
    }

    /// <summary>
    /// The answer that this request posts, and the request it says it's for: our own <c>RelayState</c>, which SAML has the provider give
    /// back. Null without an answer, or for a body that is no form of a reasonable size.
    /// </summary>
    public async Task<SamlPost?> ReadFormAsync()
    {
        var request = Context.Request;
        if (request.ContentLength > MaxBodySize
            || !MediaTypeHeaderValue.TryParse(request.ContentType, out var type)
            || !type.MediaType.Equals("application/x-www-form-urlencoded", StringComparison.OrdinalIgnoreCase))
            return null;

        try
        {
            // A body that doesn't say its length stops at the same size. Held in memory: an answer is personal, and never goes to a file.
            var form = await request.ReadFormAsync(
                new FormOptions
                {
                    BufferBody = true,
                    BufferBodyLengthLimit = MaxBodySize,
                    MemoryBufferThreshold = MaxBodySize,
                    ValueCountLimit = 8,
                    KeyLengthLimit = 100,
                    ValueLengthLimit = MaxBodySize,
                }, Context.RequestAborted);
            return form["SAMLResponse"] is [{ } posted] ? new SamlPost(posted, form["RelayState"].ToString()) : null;
        }
        catch (Exception exception) when (exception is InvalidDataException or IOException)
        {
            return null;
        }
    }

    private void Keep(Waiting waiting, ConnectionDetails connection, Kept kept) => Cookies.AppendResponseCookie(
        Context, waiting.CookieOf(kept.RequestId), Protector(waiting, connection).Protect(JsonSerializer.Serialize(kept)), Options(waiting, connection, waiting.Lifetime));

    // Null when there's none, or it was changed, expired, or kept for another request, connection or tenant.
    private Kept? Restore(Waiting waiting, ConnectionDetails connection, string requestId)
    {
        if (!IsRequestId(requestId) || Cookies.GetRequestCookie(Context, waiting.CookieOf(requestId)) is not { Length: > 0 } cookie)
            return null;

        try
        {
            var kept = JsonSerializer.Deserialize<Kept>(Protector(waiting, connection).Unprotect(cookie));
            return kept is not null && kept.RequestId == requestId && timeProvider.GetUtcNow() - kept.At < waiting.Lifetime ? kept : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    // Without an age: a browser would follow it, not the date in the past that deletes the cookie.
    private void Forget(Waiting waiting, ConnectionDetails connection, string requestId) =>
        Cookies.DeleteCookie(Context, waiting.CookieOf(requestId), Options(waiting, connection, age: null));

    private IDataProtector Protector(Waiting waiting, ConnectionDetails connection) =>
        dataProtection.CreateProtector("AuthServer.Saml", waiting.Name, Tenant().Id.ToString(), connection.Id.ToString());

    // Only the connection's own addresses get the cookie.
    private CookieOptions Options(Waiting waiting, ConnectionDetails connection, TimeSpan? age) => new()
    {
        Path = Context.Request.PathBase + SamlAddresses.Path(connection.Id),
        HttpOnly = true,
        Secure = true,
        SameSite = waiting.SameSite,
        MaxAge = age,
    };

    private SamlAddresses Ours(ConnectionDetails connection) =>
        SamlAddresses.Of(Context, Tenant().Slug, settings.Value.PublicOrigin, connection.Id);

    private CurrentTenant Tenant() => tenants.Current ?? throw new InvalidOperationException("A connection belongs to a tenant.");

    // As Send makes them: what the browser sends becomes a cookie's name.
    private static bool IsRequestId(string text) => text.Length == 33 && text[0] == '_' && text.AsSpan(1).IndexOfAnyExcept("0123456789abcdef") < 0;

    /// <summary>What a browser holds between two steps.</summary>
    /// <param name="SameSite">
    /// The provider's post comes from another site, and browsers then send only the cookies that say so. It is worth nothing alone: the
    /// answer must still be right, and for its request.
    /// </param>
    private sealed record Waiting(string Name, SameSiteMode SameSite, TimeSpan Lifetime)
    {
        public static readonly Waiting Journey = new("Journey", SameSiteMode.None, UpstreamProvider.Patience);

        public static readonly Waiting Answer = new("Answer", SameSiteMode.Lax, Redirect);

        /// <summary>One for each request: a browser may be at several providers at once, in several tabs.</summary>
        public string CookieOf(string requestId) => $".AuthServer.Saml{Name}.{requestId}";
    }

    /// <param name="Answer">Once the provider answered.</param>
    private sealed record Kept(string RequestId, DateTimeOffset At, UpstreamJourney Journey, UpstreamAnswer? Answer = null)
    {
        /// <summary>Nothing of it: an answer is personal.</summary>
        public override string ToString() => nameof(Kept);
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The answer of connection {ConnectionId}'s provider was refused ({Failure}).")]
    private static partial void LogRefused(ILogger logger, Guid connectionId, string failure);
}
