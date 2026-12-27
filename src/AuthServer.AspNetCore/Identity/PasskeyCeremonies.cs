using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.AspNetCore.Identity;

/// <summary>What a page needs to ask the browser for a passkey: the options for its script, and the challenge for its form.</summary>
/// <param name="Options">WebAuthn's options, as JSON. Nothing in them is secret.</param>
/// <param name="Challenge">What the server must read back with the answer, protected with Data Protection.</param>
internal sealed record PasskeyRequest(string Options, string Challenge);

/// <summary>A passkey's answer whose signature is right. Whether it was used before is <see cref="PasskeyService.UseAsync"/>'s to say.</summary>
internal sealed record PasskeyAnswer(User User, UserPasskeyInfo Passkey, DateTimeOffset ChallengeMadeAt);

/// <summary>
/// WebAuthn's two exchanges with the browser, adding a passkey and signing in with one (ADR-0026). Identity's
/// <see cref="PasskeyHandler{TUser}"/> makes the options and checks the answers; this gives it AuthServer's own options and domain,
/// never the app-wide <see cref="IdentityPasskeyOptions"/>, and keeps the challenge in the page's form instead of Identity's two-factor
/// cookie: both are a host app's.
/// </summary>
/// <remarks>
/// The challenge is protected for the tenant, for what it asks and, when adding, for the user, with their security stamp. It isn't
/// stored, so nothing tells here whether an answer comes twice.
/// </remarks>
internal sealed partial class PasskeyCeremonies(
    UserManager<User> userManager,
    ITenantContext tenantContext,
    IDataProtectionProvider dataProtection,
    IHttpContextAccessor accessor,
    IOptions<AuthServerOptions> options,
    TimeProvider timeProvider,
    ILogger<PasskeyCeremonies> logger)
{
    /// <summary>How long the sign-in pages' challenge can be answered: people leave them open.</summary>
    public static readonly TimeSpan SignInLifetime = TimeSpan.FromHours(1);

    /// <summary>How long a new passkey can be added once the password was asked.</summary>
    public static readonly TimeSpan AddLifetime = TimeSpan.FromMinutes(10);

    private const string Purpose = "AuthServer.Passkeys";
    private const string Required = "required";

    private readonly PasskeyDomain? _domain = PasskeyDomain.For(options.Value, RequestOf(accessor));

    /// <summary>Whether this server can have passkeys: not on an IP address.</summary>
    public bool Available => _domain is not null;

    /// <summary>
    /// Asks for any passkey of this domain: the page says nothing about which accounts have one. Null when passkeys are off.
    /// </summary>
    public async Task<PasskeyRequest?> StartSignInAsync()
    {
        if (_domain is null)
            return null;

        var made = await Handler(_domain).MakeRequestOptionsAsync(user: null, HttpContextOf(accessor));
        return new PasskeyRequest(made.RequestOptionsJson, Protect(SignInProtector(), made.AssertionState, stamp: null));
    }

    /// <summary>
    /// The user whose passkey signed the page's challenge, unlocked, on this server's origin; null for everything else, with one
    /// answer for all: an unknown passkey, another tenant's, an expired page, or no passkey at all.
    /// </summary>
    public async Task<PasskeyAnswer?> CheckSignInAsync(string? credential, string? challenge)
    {
        if (_domain is null || string.IsNullOrEmpty(credential) || Unprotect(SignInProtector(), challenge, SignInLifetime) is not { } asked)
            return null;

        var result = await Handler(_domain).PerformAssertionAsync(new PasskeyAssertionContext
        {
            HttpContext = HttpContextOf(accessor),
            CredentialJson = credential,
            AssertionState = asked.State,
        });
        if (result.Succeeded)
            return new PasskeyAnswer(result.User, result.Passkey, asked.MadeAt);

        LogUnexpected(result.Failure);
        return null;
    }

    /// <summary>
    /// Asks the browser to make a passkey for the user, whose password was just asked again. It's labelled with their address and the
    /// tenant's name, since every tenant shares the domain. Null when passkeys are off.
    /// </summary>
    public async Task<PasskeyRequest?> StartAddingAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (_domain is null)
            return null;

        var label = $"{user.Email} ({Tenant().DisplayName})";
        var made = await Handler(_domain).MakeCreationOptionsAsync(
            new PasskeyUserEntity { Id = user.Id.ToString(), Name = label, DisplayName = label }, HttpContextOf(accessor));
        return new PasskeyRequest(made.CreationOptionsJson, Protect(AddProtector(user), made.AttestationState, user.SecurityStamp));
    }

    /// <summary>
    /// The passkey the browser made for the user, to be stored; null when it can't be, whatever the reason. The password asked before
    /// is worth nothing once the user's security stamp changed: a page open since before a new password, or since before a passkey was
    /// removed, adds none.
    /// </summary>
    public async Task<UserPasskeyInfo?> CheckAddedAsync(User user, string? credential, string? challenge)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (_domain is null || string.IsNullOrEmpty(credential) || Unprotect(AddProtector(user), challenge, AddLifetime) is not { } asked
            || !string.Equals(asked.Stamp, user.SecurityStamp, StringComparison.Ordinal))
            return null;

        var result = await Handler(_domain).PerformAttestationAsync(new PasskeyAttestationContext
        {
            HttpContext = HttpContextOf(accessor),
            CredentialJson = credential,
            AttestationState = asked.State,
        });
        // The handler limits what comes with the passkey, but PostgreSQL's text can't hold every character it lets through.
        if (result.Succeeded)
            return result.Passkey.Transports?.Any(transport => transport.Any(char.IsControl)) is true ? null : result.Passkey;

        LogUnexpected(result.Failure);
        return null;
    }

    // Every option that matters is set here: the handler would otherwise follow its defaults, such as the request's Host.
    private PasskeyHandler<User> Handler(PasskeyDomain domain) => new(userManager, Options.Create(new IdentityPasskeyOptions
    {
        ServerDomain = domain.Domain,
        // Found without typing an address, and always unlocked by a fingerprint, a face or a PIN: that's the second factor.
        ResidentKeyRequirement = Required,
        UserVerificationRequirement = Required,
        AttestationConveyancePreference = "none",
        ValidateOrigin = context => ValueTask.FromResult(
            !context.CrossOrigin && string.Equals(context.Origin, domain.Origin, StringComparison.Ordinal)),
    }));

    // The stamp goes inside, never in the protector's purpose: Data Protection logs purposes at Trace.
    private string Protect(IDataProtector protector, string? state, string? stamp) => protector.Protect(JsonSerializer.Serialize(
        new Challenge(state ?? throw new InvalidOperationException("Identity gave no passkey challenge."), timeProvider.GetUtcNow(), stamp)));

    // Null when the field was changed, expired, or protected for something or someone else.
    private Challenge? Unprotect(IDataProtector protector, string? challenge, TimeSpan lifetime)
    {
        if (string.IsNullOrEmpty(challenge))
            return null;

        try
        {
            var asked = JsonSerializer.Deserialize<Challenge>(protector.Unprotect(challenge));
            return asked is not null && timeProvider.GetUtcNow() - asked.MadeAt < lifetime ? asked : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    private IDataProtector SignInProtector() => dataProtection.CreateProtector(Purpose, "SignIn", Tenant().Id.ToString());

    private IDataProtector AddProtector(User user) =>
        dataProtection.CreateProtector(Purpose, "Add", user.TenantId.ToString(), user.Id.ToString());

    private CurrentTenant Tenant() => tenantContext.Current ?? throw new InvalidOperationException("Passkeys belong to a tenant's pages.");

    // Identity's handler turns any exception into a refusal, a database error included: its type is logged, never its message, nor the
    // handler's, which may quote what the browser sent. What was sent in a wrong format is no surprise.
    private void LogUnexpected(PasskeyException failure)
    {
        if (failure.InnerException is { } inner and not (JsonException or FormatException or CryptographicException))
            LogFailure(logger, inner.GetType().FullName ?? inner.GetType().Name);
    }

    private static HttpContext HttpContextOf(IHttpContextAccessor accessor) =>
        accessor.HttpContext ?? throw new InvalidOperationException("Passkeys need a request.");

    private static HttpRequest RequestOf(IHttpContextAccessor accessor) => HttpContextOf(accessor).Request;

    /// <summary>What the protected field holds. Identity's state has the challenge and, when adding, the user.</summary>
    /// <param name="Stamp">When adding, the user's security stamp once their password was checked.</param>
    private sealed record Challenge(string State, DateTimeOffset MadeAt, string? Stamp);

    [LoggerMessage(Level = LogLevel.Warning, Message = "A passkey was refused because checking it failed ({ExceptionType}).")]
    private static partial void LogFailure(ILogger logger, string exceptionType);
}
