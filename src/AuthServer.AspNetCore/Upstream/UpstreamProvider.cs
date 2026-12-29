using System.Text.Encodings.Web;
using System.Text.Json;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Connections;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Protocols.OpenIdConnect;
using Microsoft.IdentityModel.Tokens;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Upstream;

/// <summary>
/// What a browser went to a provider for, kept until it comes back: in the protected <c>state</c> (ADR-0030), or in a cookie of
/// <see cref="SamlProvider"/>'s (ADR-0034).
/// </summary>
/// <param name="ReturnUrl">Where to go once signed in: a local address, checked before it's put here.</param>
/// <param name="IsPersistent">"Keep me signed in".</param>
/// <param name="LinkSessionId">
/// Null to sign in. Else the session of the administrator who links their own account: only a request in that session may finish it.
/// </param>
internal sealed record UpstreamJourney(string? ReturnUrl, bool IsPersistent, Guid? LinkSessionId = null);

/// <summary>How a provider's answer went.</summary>
internal enum UpstreamOutcome
{
    /// <summary>It names someone (<see cref="UpstreamResult.Answer"/>).</summary>
    Accepted,

    /// <summary>The person gave up at the provider, or it said no to them.</summary>
    Denied,

    /// <summary>Anything else: an error, a wrong signature, issuer or audience, an answer already used or from another browser.</summary>
    Refused,

    /// <summary>The provider couldn't be called.</summary>
    Unreachable,
}

/// <param name="Journey">Null when the answer isn't one that this browser waited for.</param>
/// <param name="Answer">Only with <see cref="UpstreamOutcome.Accepted"/>.</param>
/// <param name="Error">The provider's OAuth error code, or its SAML status, when it's a known one: never its own text.</param>
internal sealed record UpstreamResult(UpstreamOutcome Outcome, UpstreamJourney? Journey, UpstreamAnswer? Answer = null, string? Error = null);

/// <summary>
/// Speaks OpenID Connect with a connection's provider (ADR-0030), through ASP.NET Core's own handler: the code flow with PKCE, a nonce,
/// and a <c>state</c> that only this browser, this tenant and this connection can use. A SAML connection's browser goes on to
/// <see cref="SamlProvider"/>, so that a caller needn't know which protocol its provider speaks.
/// </summary>
/// <remarks>
/// The handler is made for one request, with that connection's options. Nothing is registered: no scheme, no options, so a host app
/// that uses the same library for a sign-in of its own is apart. It gets no logger, since it would write the provider's own text, which
/// can quote an address: what went wrong is logged here, as the connection's id and a kind of failure.
/// </remarks>
internal sealed partial class UpstreamProvider(
    IHttpContextAccessor accessor,
    IConnectionStore connections,
    SamlProvider saml,
    UpstreamBackchannel backchannel,
    UpstreamMetadata metadata,
    IDataProtectionProvider dataProtection,
    ITenantContext tenants,
    IOptions<AuthServerOptions> settings,
    TimeProvider timeProvider,
    ILogger<UpstreamProvider> logger)
{
    private const string LinkSessionItem = "authserver.link_session";

    /// <summary>How long a person has at the provider. The handler's cookies and its nonce last as long.</summary>
    internal static readonly TimeSpan Patience = TimeSpan.FromMinutes(15);

    // OAuth's and OpenID Connect's codes. Any other text may be the provider's own words.
    private static readonly HashSet<string> KnownErrors = new(StringComparer.Ordinal)
    {
        Errors.AccessDenied, Errors.AccountSelectionRequired, Errors.ConsentRequired, Errors.InteractionRequired, Errors.InvalidClient,
        Errors.InvalidGrant, Errors.InvalidRequest, Errors.InvalidScope, Errors.LoginRequired, Errors.ServerError,
        Errors.TemporarilyUnavailable, Errors.UnauthorizedClient, Errors.UnsupportedGrantType, Errors.UnsupportedResponseType,
    };

    private HttpContext Context => accessor.HttpContext ?? throw new InvalidOperationException("A provider signs in a browser.");

    /// <summary>
    /// Where a connection's provider sends the browser back: what the customer registers at the provider. One address for each connection,
    /// so that one provider's answer can't be passed off as another's (RFC 9700).
    /// </summary>
    public static string RedirectUri(HttpContext context, string tenantSlug, Uri? publicOrigin, Guid connectionId)
    {
        ArgumentNullException.ThrowIfNull(context);
        return TenantPaths.PublicRoot(context.Request, tenantSlug, publicOrigin) + CallbackPath(connectionId);
    }

    private static string CallbackPath(Guid connectionId) => SamlAddresses.Path(connectionId) + "/callback";

    /// <summary>
    /// Sends the browser to the provider: the response is written. False, with nothing written, when the provider can't be reached or
    /// the connection's secret can't be read.
    /// </summary>
    /// <param name="fresh">An app asked for a sign-in now, not one from before: the provider is asked for the same.</param>
    public async Task<bool> SendAsync(ConnectionDetails connection, UpstreamJourney journey, bool fresh)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(journey);

        if (connection.Kind is ConnectionKind.Saml)
        {
            saml.Send(connection, journey, fresh);
            return true;
        }

        if (connection.Kind is ConnectionKind.Ldap)
            throw new InvalidOperationException("A directory has no page of its own: its password is typed here (ADR-0035).");

        if (await HandlerAsync(connection, new OpenIdConnectEvents
        {
            OnRedirectToIdentityProvider = redirect =>
            {
                redirect.ProtocolMessage.RedirectUri =
                    RedirectUri(redirect.HttpContext, tenants.Current!.Slug, settings.Value.PublicOrigin, connection.Id);
                return Task.CompletedTask;
            },
        }) is not { } handler)
            return false;

        var properties = new AuthenticationProperties { RedirectUri = journey.ReturnUrl ?? "/", IsPersistent = journey.IsPersistent };
        if (journey.LinkSessionId is { } sessionId)
            properties.Items[LinkSessionItem] = sessionId.ToString();
        // Google documents no "login": choosing the account is the most it can be asked for.
        if (fresh)
            properties.SetParameter(Parameters.Prompt, connection.Kind == ConnectionKind.Google ? PromptValues.SelectAccount : PromptValues.Login);

        try
        {
            await handler.ChallengeAsync(properties);
            return true;
        }
        catch (Exception exception) when (!Context.RequestAborted.IsCancellationRequested)
        {
            LogUnreachable(logger, connection.Id, KindOf(exception));
            return false;
        }
    }

    /// <summary>Checks the provider's answer, which this request carries. The caller writes the response.</summary>
    public async Task<UpstreamResult> ReceiveAsync(ConnectionDetails connection)
    {
        ArgumentNullException.ThrowIfNull(connection);
        if (connection.Kind is ConnectionKind.Saml)
            return await saml.TakeAsync(connection);

        UpstreamResult? result = null;
        JsonElement? userInfo = null;
        var handler = await HandlerAsync(connection, new OpenIdConnectEvents
        {
            // RFC 9207: a provider that says who it is must be this connection's.
            OnMessageReceived = received =>
            {
                if (received.ProtocolMessage.Iss is { Length: > 0 } issuer && !string.Equals(issuer, connection.Issuer, StringComparison.Ordinal))
                    received.Fail(new AnotherProviderException());
                return Task.CompletedTask;
            },
            // OpenID Connect lets a provider skip the signature over TLS, and the handler takes such a token. None of them does it. A header
            // may name an algorithm and the signature be missing, which the library takes for an unsigned token too: look at both.
            OnTokenValidated = validated =>
            {
                if (validated.SecurityToken is not { SignatureAlgorithm: not (null or "" or SecurityAlgorithms.None), RawSignature.Length: > 0 })
                    validated.Fail(new UnsignedTokenException());
                return Task.CompletedTask;
            },
            OnUserInformationReceived = received =>
            {
                userInfo = received.User.RootElement.Clone();
                return Task.CompletedTask;
            },
            OnTicketReceived = ticket =>
            {
                var journey = JourneyOf(ticket.Properties, ticket.ReturnUri);
                result = UpstreamClaims.Read(connection, ticket.Principal!.Claims, userInfo) is { } answer
                    ? new UpstreamResult(UpstreamOutcome.Accepted, journey, answer)
                    : Refuse(connection, journey, new NoSubjectException());
                ticket.HandleResponse();
                return Task.CompletedTask;
            },
            OnAccessDenied = denied =>
            {
                result = new UpstreamResult(UpstreamOutcome.Denied, JourneyOf(denied.Properties), Error: Errors.AccessDenied);
                denied.HandleResponse();
                return Task.CompletedTask;
            },
            OnRemoteFailure = failure =>
            {
                result = Refuse(connection, JourneyOf(failure.Properties), failure.Failure!);
                failure.HandleResponse();
                return Task.CompletedTask;
            },
        });

        if (handler is null)
            return new UpstreamResult(UpstreamOutcome.Unreachable, null);
        await handler.HandleRequestAsync();
        Context.RequestAborted.ThrowIfCancellationRequested();
        return result ?? new UpstreamResult(UpstreamOutcome.Refused, null);
    }

    private static UpstreamJourney? JourneyOf(AuthenticationProperties? properties, string? returnUrl = null) => properties is null
        ? null
        : new UpstreamJourney(
            returnUrl ?? properties.RedirectUri, properties.IsPersistent,
            properties.Items.TryGetValue(LinkSessionItem, out var item) && Guid.TryParse(item, out var sessionId) ? sessionId : null);

    private UpstreamResult Refuse(ConnectionDetails connection, UpstreamJourney? journey, Exception exception)
    {
        if (IsUnreachable(exception))
        {
            LogUnreachable(logger, connection.Id, KindOf(exception));
            return new UpstreamResult(UpstreamOutcome.Unreachable, journey);
        }

        var error = exception.Data[Parameters.Error] is string code && KnownErrors.Contains(code) ? code : null;
        LogRefused(logger, connection.Id, error ?? KindOf(exception));
        return new UpstreamResult(UpstreamOutcome.Refused, journey, Error: error);
    }

    private static bool IsUnreachable(Exception? exception)
    {
        for (; exception is not null; exception = exception.InnerException)
        {
            if (exception is HttpRequestException or IOException or OperationCanceledException or WrongIssuerException)
                return true;
        }

        return false;
    }

    // Its type alone: a message can hold the provider's text, a token or an address.
    private static string KindOf(Exception exception) => exception.GetBaseException().GetType().Name;

    private async Task<OpenIdConnectHandler?> HandlerAsync(ConnectionDetails connection, OpenIdConnectEvents events)
    {
        var tenant = tenants.Current ?? throw new InvalidOperationException("A connection belongs to a tenant.");
        if (await connections.FindSecretAsync(connection.Id, Context.RequestAborted) is not { } secret)
            return null;

        var options = new OpenIdConnectOptions
        {
            Authority = connection.Issuer,
            ClientId = connection.ClientId,
            ClientSecret = secret,
            CallbackPath = CallbackPath(connection.Id),
            // Never used: the ticket is handled in its event. The library wants a name.
            SignInScheme = AuthServerDefaults.AuthenticationScheme,
            ResponseType = OpenIdConnectResponseType.Code,
            ResponseMode = OpenIdConnectResponseMode.Query,
            // One more address to call, for a request that holds nothing secret or personal.
            PushedAuthorizationBehavior = PushedAuthorizationBehavior.Disable,
            GetClaimsFromUserInfoEndpoint = connection.Kind == ConnectionKind.Oidc,
            MapInboundClaims = false,
            SaveTokens = false,
            DisableTelemetry = true,
            RemoteAuthenticationTimeout = Patience,
            Backchannel = backchannel.Client,
            ConfigurationManager = metadata.For(connection),
            TimeProvider = timeProvider,
            Events = events,
        };
        options.TokenValidationParameters.ValidIssuer = connection.Issuer;
        options.ProtocolValidator.NonceLifetime = Patience;
        options.ClaimActions.Clear();
        options.Scope.Clear();
        foreach (var scope in new[] { Scopes.OpenId, Scopes.Profile, Scopes.Email })
            options.Scope.Add(scope);
        Configure(options.CorrelationCookie, ".AuthServer.Upstream.");
        Configure(options.NonceCookie, ".AuthServer.UpstreamNonce.");

        // The protection's purpose names the tenant and the connection: another's state can't be read here.
        new OpenIdConnectPostConfigureOptions(dataProtection).PostConfigure($"AuthServer.Upstream/{tenant.Id}/{connection.Id}", options);

        var handler = new OpenIdConnectHandler(new FixedOptions(options), NullLoggerFactory.Instance, HtmlEncoder.Default, UrlEncoder.Default);
        await handler.InitializeAsync(new AuthenticationScheme("AuthServer.Upstream", null, typeof(OpenIdConnectHandler)), Context);
        return handler;
    }

    // Lax: the browser comes back with a link from the provider's site. The library's own are for an answer that is posted.
    private static void Configure(CookieBuilder cookie, string name)
    {
        cookie.Name = name;
        cookie.HttpOnly = true;
        cookie.SecurePolicy = CookieSecurePolicy.Always;
        cookie.SameSite = SameSiteMode.Lax;
    }

    private sealed class FixedOptions(OpenIdConnectOptions options) : IOptionsMonitor<OpenIdConnectOptions>
    {
        public OpenIdConnectOptions CurrentValue => options;

        public OpenIdConnectOptions Get(string? name) => options;

        public IDisposable? OnChange(Action<OpenIdConnectOptions, string?> listener) => null;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The provider of connection {ConnectionId} could not be reached ({Failure}).")]
    private static partial void LogUnreachable(ILogger logger, Guid connectionId, string failure);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The answer of connection {ConnectionId}'s provider was refused ({Failure}).")]
    private static partial void LogRefused(ILogger logger, Guid connectionId, string failure);
}

/// <summary>The answer names another issuer than the connection's (RFC 9207). Its type is what gets logged.</summary>
internal sealed class AnotherProviderException() : Exception("Another provider answered.");

/// <summary>The provider's ID token has no signature. Its type is what gets logged.</summary>
internal sealed class UnsignedTokenException() : Exception("The provider's ID token isn't signed.");

/// <summary>The provider's ID token doesn't say who signed in. Its type is what gets logged.</summary>
internal sealed class NoSubjectException() : Exception("The provider's ID token names nobody.");
