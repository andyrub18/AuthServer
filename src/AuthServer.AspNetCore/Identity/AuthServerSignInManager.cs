using System.Security.Claims;
using AuthServer.AspNetCore.Protocol;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;
using IdentitySignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// Identity's sign-in manager, signing users into the server's own cookie scheme instead of Identity's default one,
/// with a server-side session behind each cookie (ADR-0002).
/// </summary>
/// <remarks>
/// A second factor (ADR-0021): when the user has an authenticator app, or needs one (<see cref="MfaRequirement"/>), the right password opens no
/// session. It signs in <see cref="AuthServerDefaults.TwoFactorScheme"/> instead, which only the second step reads, and which
/// holds the user, the tenant, the security stamp and "keep me signed in" for 5 minutes. Identity's own two-factor schemes belong
/// to a host app if they exist: every method of Identity's that reads or writes them is overridden here.
/// A password's failure is counted while holding the user's row (ADR-0022), so passwords sent at once can't get around lockout, nor
/// around the 100 wrong ones in a row that block the password (ADR-0024).
/// Both steps go through ADR-0023's limits first, and every sign-in with a wrong password checks one hash, known account or not.
/// A passkey (ADR-0026) is both factors at once, or the second step after a password; no lockout or blocked password stops it.
/// The tenant's own identity provider (ADR-0030) takes the password's place, and nothing that protects the password stops it either. Where
/// it's the only way in, a password and a passkey are refused with the answers they always get.
/// </remarks>
public sealed class AuthServerSignInManager : SignInManager<User>
{
    /// <summary>How long the step between the password and the second factor lasts (ADR-0021).</summary>
    public static readonly TimeSpan TwoFactorLifetime = TimeSpan.FromMinutes(5);

    private const string PersistentClaim = "authserver_persistent";

    // Which connection signed the user in: on the two-factor cookie, and on its way to the event. Never in the session's cookie.
    private const string ConnectionClaim = "authserver_connection";

    private readonly SessionService _sessions;
    private readonly AuditService _audit;
    private readonly AuthenticatorService _authenticators;
    private readonly PasskeyService _passkeys;
    private readonly ITenantContext _tenantContext;
    private readonly IUserLockStore _locks;
    private readonly ConnectionService _connections;
    private readonly ExternalLoginService _externalLogins;

    // Whether the sign-in under way has checked a password hash, which is what takes its time.
    private bool _hashChecked;

    public AuthServerSignInManager(
        UserManager<User> userManager,
        IHttpContextAccessor contextAccessor,
        IUserClaimsPrincipalFactory<User> claimsFactory,
        IOptions<IdentityOptions> optionsAccessor,
        ILogger<SignInManager<User>> logger,
        IAuthenticationSchemeProvider schemes,
        IUserConfirmation<User> confirmation,
        SessionService sessions,
        AuditService audit,
        AuthenticatorService authenticators,
        PasskeyService passkeys,
        ITenantContext tenantContext,
        IUserLockStore locks,
        ConnectionService connections,
        ExternalLoginService externalLogins)
        : base(userManager, contextAccessor, claimsFactory, optionsAccessor, logger, schemes, confirmation)
    {
        AuthenticationScheme = AuthServerDefaults.AuthenticationScheme;
        _sessions = sessions;
        _audit = audit;
        _authenticators = authenticators;
        _passkeys = passkeys;
        _tenantContext = tenantContext;
        _locks = locks;
        _connections = connections;
        _externalLogins = externalLogins;
    }

    // Internal types, so not constructor parameters of this public class.
    private RequestLimits Limits => Context.RequestServices.GetRequiredService<RequestLimits>();

    private PasskeyCeremonies Ceremonies => Context.RequestServices.GetRequiredService<PasskeyCeremonies>();

    private LdapProvider Directory => Context.RequestServices.GetRequiredService<LdapProvider>();

    private DecoyPassword Decoy => Context.RequestServices.GetRequiredService<DecoyPassword>();

    /// <summary>
    /// Identity's sign-in with an email and a password, recording a failure for an unknown account too. Its event has no subject and
    /// nothing of what was typed (ADR-0006). Past ADR-0023's limits nothing is checked, the right password included, and the answer is
    /// <see cref="IsRateLimited"/>, with the response's status set to 429.
    /// </summary>
    public override Task<IdentitySignInResult> PasswordSignInAsync(string userName, string password, bool isPersistent, bool lockoutOnFailure)
    {
        ArgumentNullException.ThrowIfNull(userName);

        return LimitedAsync(UserManager.NormalizeName(userName), async () =>
        {
            if (await UserManager.FindByNameAsync(userName) is { } user)
                return await SignInWithPasswordAsync(user, password, isPersistent, lockoutOnFailure);

            CheckDecoy(null, password);
            await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, Reason: AuditReasons.UnknownAccount, Actor: AuditActor.Anonymous));

            // Never Identity's own method here: it looks the account up again, and one created since would come back through the
            // method below, which would wait for a second place while this request holds the first.
            return (IdentitySignInResult.Failed, Failed: true);
        });
    }

    /// <summary>As <see cref="PasswordSignInAsync(string, string, bool, bool)"/>, for a user already found.</summary>
    public override Task<IdentitySignInResult> PasswordSignInAsync(User user, string password, bool isPersistent, bool lockoutOnFailure)
    {
        ArgumentNullException.ThrowIfNull(user);

        return LimitedAsync(user.NormalizedUserName ?? string.Empty, () => SignInWithPasswordAsync(user, password, isPersistent, lockoutOnFailure));
    }

    // ADR-0023: one of the address's places while the password is checked, and a failure counted before the place is free again.
    private async Task<IdentitySignInResult> LimitedAsync(string normalizedEmail, Func<Task<(IdentitySignInResult Result, bool Failed)>> signIn)
    {
        using var turn = await Limits.EnterSignInAsync(normalizedEmail);
        if (turn.IsRefused)
            return RateLimited;

        var (result, failed) = await signIn();
        if (failed)
            turn.CountFailure();
        return result;
    }

    // The time of a hash, for a sign-in refused without one: the user's own if they have a password, whose answer is ignored.
    private void CheckDecoy(User? user, string password) =>
        UserManager.PasswordHasher.VerifyHashedPassword(user ?? new User(), user?.PasswordHash ?? Decoy.Hash, password);

    /// <summary>Takes a place to check a signed-in user's password again (ADR-0023); dispose it once checked.</summary>
    internal Task<LimitedTurn> EnterCheckAsync() => Limits.EnterCheckAsync();

    /// <summary>Whether <paramref name="result"/> means that nothing was checked: a limit was reached (ADR-0023).</summary>
    public static bool IsRateLimited(IdentitySignInResult result) => ReferenceEquals(result, RateLimited);

    // Identity has no such answer: a plain failure, told apart by reference.
    private static readonly IdentitySignInResult RateLimited = new RateLimitedResult();

    private sealed class RateLimitedResult : IdentitySignInResult;

    /// <summary>
    /// Identity's sign-in with a password, recording why it failed. Identity refuses a disabled or unconfirmed account before it
    /// looks at the lockout or the password. For an unconfirmed account this then does both, as Identity does for the others, so
    /// guesses count toward the lockout: <c>NotAllowed</c> for an account that isn't disabled means the password was right.
    /// A disabled account's reason doesn't say whether it was. <c>Failed</c> is false when the password was right, for an unconfirmed
    /// account too.
    /// </summary>
    private async Task<(IdentitySignInResult Result, bool Failed)> SignInWithPasswordAsync(
        User user, string password, bool isPersistent, bool lockoutOnFailure)
    {
        // Their provider is the only way in (ADR-0030): right or wrong, the password gets the common answer in the time of any other, and
        // is never counted against the account. A disabled user's reason stays the more useful one.
        if (user.DisabledAt is null && await _connections.IsOnlyWayInAsync(user, Context.RequestAborted))
        {
            CheckDecoy(user, password);
            await _audit.RecordAsync(new AuditRecord(
                AuditActions.UserSignInFailed, AuditSubject.User(user.Id), AuditReasons.ProviderRequired, Actor: AuditActor.Anonymous));
            return (IdentitySignInResult.Failed, Failed: true);
        }

        _hashChecked = false;
        var result = await base.PasswordSignInAsync(user, password, isPersistent, lockoutOnFailure);
        if (result.Succeeded || result.RequiresTwoFactor)
            return (result, Failed: false);

        if (result.IsNotAllowed && user.DisabledAt is null && !await UserManager.IsEmailConfirmedAsync(user))
            result = await CheckUnconfirmedAsync(user, password, lockoutOnFailure);

        // A disabled or locked account, a blocked password, or none: its answer takes as long as a wrong password's.
        if (!_hashChecked)
            CheckDecoy(user, password);

        var reason = result switch
        {
            { IsNotAllowed: true } => user.DisabledAt is null ? AuditReasons.EmailUnconfirmed : AuditReasons.Disabled,
            _ when IsPasswordBlocked(result) => AuditReasons.PasswordBlocked,
            { IsLockedOut: true } when !LockedTheAccount(result) => AuditReasons.LockedOut,
            _ => AuditReasons.WrongPassword,
        };
        // Nobody proved who they are, whoever the browser is signed in as.
        var subject = AuditSubject.User(user.Id);
        await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, subject, reason, Actor: AuditActor.Anonymous));

        if (LockedTheAccount(result))
            await _audit.RecordAsync(new AuditRecord(AuditActions.UserLockedOut, subject, Actor: AuditActor.Anonymous));
        if (BlockedThePassword(result))
            await _audit.RecordAsync(new AuditRecord(AuditActions.UserPasswordBlocked, subject, Actor: AuditActor.Anonymous));

        return (result, Failed: reason != AuditReasons.EmailUnconfirmed);
    }

    /// <summary>
    /// Identity's check of a password, which opens no session, with its failure counted one attempt at a time (ADR-0022). It repeats
    /// the order of Identity's own: whether the account may sign in, the lockout, the password, then the count. A password blocked by
    /// 100 wrong ones in a row (<see cref="IsPasswordBlocked"/>) comes before the lockout, which ends while it doesn't: its hash isn't
    /// checked, so nothing tells whether it was right. The attempt that locked the account answers <see cref="LockedTheAccount"/>, and
    /// the one that blocked the password <see cref="BlockedThePassword"/>.
    /// </summary>
    public override async Task<IdentitySignInResult> CheckPasswordSignInAsync(User user, string password, bool lockoutOnFailure)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (user.DisabledAt is null && user.IsPasswordBlocked)
            return PasswordBlocked;

        return await PreSignInCheck(user)
            ?? await CheckAndCountAsync(user, password, lockoutOnFailure, CanSignInAsync, IdentitySignInResult.Success);
    }

    // For an account refused only for its unconfirmed address: the lockout first, then the password, counting a wrong one. It still
    // never signs the account in.
    private async Task<IdentitySignInResult> CheckUnconfirmedAsync(User user, string password, bool lockoutOnFailure) =>
        await UserManager.IsLockedOutAsync(user)
            ? await LockedOut(user)
            : await CheckAndCountAsync(user, password, lockoutOnFailure, current => Task.FromResult(current.DisabledAt is null),
                IdentitySignInResult.NotAllowed);

    // The hash is checked before the user's row is held: it's slow, anyone who knows an address can ask for it, and a request that
    // waits for the row keeps a database connection. What the attempt is worth is decided on the user as read again under the row:
    // attempts sent at once are taken one after the other, and a right password doesn't get past an account locked since.
    private async Task<IdentitySignInResult> CheckAndCountAsync(
        User user, string password, bool lockoutOnFailure, Func<User, Task<bool>> mayTry, IdentitySignInResult right)
    {
        _hashChecked = user.PasswordHash is not null;
        var matches = await UserManager.CheckPasswordAsync(user, password);
        // Read after the check, which may have hashed the password again.
        var checkedHash = user.PasswordHash;

        return await _locks.RunLockedAsync(user, async () =>
        {
            if (!await mayTry(user))
                return IdentitySignInResult.NotAllowed;
            if (user.IsPasswordBlocked)
                return PasswordBlocked;
            if (await UserManager.IsLockedOutAsync(user))
                return await LockedOut(user);

            // A password changed since the check isn't the one that was typed.
            if (matches && user.PasswordHash == checkedHash)
                return (await ResetCountsAsync(user)).Succeeded ? right : IdentitySignInResult.Failed;

            if (!lockoutOnFailure)
                return IdentitySignInResult.Failed;

            // Both counts in one save. An invited user has no password to block.
            if (user.PasswordHash is not null)
                user.FailedPasswords++;
            return (await UserManager.AccessFailedAsync(user)).Succeeded
                ? new CountedFailure(await UserManager.IsLockedOutAsync(user), user.IsPasswordBlocked)
                : IdentitySignInResult.Failed;
        });
    }

    // The right password: no more wrong ones in a row (ADR-0024), even with a code still to come. The lockout's count waits for that
    // code (ADR-0021). One save, and none when both are at zero already.
    private async Task<IdentityResult> ResetCountsAsync(User user)
    {
        var hadFailures = user.FailedPasswords > 0;
        user.FailedPasswords = 0;
        if (!user.TwoFactorEnabled && user.AccessFailedCount > 0)
            return await UserManager.ResetAccessFailedCountAsync(user);
        return hadFailures ? await UserManager.UpdateAsync(user) : IdentityResult.Success;
    }

    /// <summary>
    /// Whether <paramref name="result"/> answers the attempt that locked the account, not one that found it locked. Read under the
    /// user's row, so of attempts sent at once, one is.
    /// </summary>
    internal static bool LockedTheAccount(IdentitySignInResult result) => result is CountedFailure { IsLockedOut: true };

    /// <summary>Whether <paramref name="result"/> answers the attempt that blocked the password: the 100th wrong one in a row (ADR-0024).</summary>
    internal static bool BlockedThePassword(IdentitySignInResult result) => result is CountedFailure { PasswordBlocked: true };

    /// <summary>
    /// Whether <paramref name="result"/> means that the password was blocked before this attempt (ADR-0024): refused, right or wrong,
    /// and not counted. Only a new password ends it.
    /// </summary>
    public static bool IsPasswordBlocked(IdentitySignInResult result) => ReferenceEquals(result, PasswordBlocked);

    // Identity has no such answer: a plain failure, told apart by reference. Identity's PasswordSignInAsync passes it on as it is.
    private static readonly IdentitySignInResult PasswordBlocked = new PasswordBlockedResult();

    private sealed class PasswordBlockedResult : IdentitySignInResult;

    // A wrong password that was counted, and what the count did.
    private sealed class CountedFailure : IdentitySignInResult
    {
        public CountedFailure(bool locked, bool passwordBlocked) => (IsLockedOut, PasswordBlocked) = (locked, passwordBlocked);

        public bool PasswordBlocked { get; }
    }

    /// <summary>
    /// Whether signing in needs a second factor: the user has an authenticator app, or needs one (<see cref="MfaRequirement"/>).
    /// </summary>
    public bool NeedsSecondFactor(User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return user.TwoFactorEnabled || MfaRequirement.AppliesTo(_tenantContext.Current, user);
    }

    /// <summary>
    /// After the right password: a session, or the step to the second factor. Never Identity's two-factor cookie, which is a host
    /// app's if it exists, and never a remembered browser. Nothing skips the second step: Identity's callers that would (its passkey
    /// and external sign-ins) are refused. A passkey signs in through <see cref="SignInWithPasskeyAsync"/>, and an identity provider
    /// through <see cref="SignInWithProviderAsync"/>.
    /// </summary>
    protected override async Task<IdentitySignInResult> SignInOrTwoFactorAsync(
        User user, bool isPersistent, string? loginProvider = null, bool bypassTwoFactor = false)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (loginProvider is not null)
            throw new NotSupportedException("AuthServer signs in through identity providers on its own (ADR-0030).");
        if (bypassTwoFactor)
            throw new NotSupportedException("Every sign-in asks for the second factor its user or tenant needs (ADR-0021).");

        return await SignInOrTwoFactorAsync(user, isPersistent, AuthenticationMethods.Password, connectionId: null)
            ? IdentitySignInResult.Success
            : IdentitySignInResult.TwoFactorRequired;
    }

    // Whether a session was opened; false when the second step comes next.
    private async Task<bool> SignInOrTwoFactorAsync(User user, bool isPersistent, string firstMethod, Guid? connectionId)
    {
        if (NeedsSecondFactor(user))
        {
            var identity = new ClaimsIdentity(AuthServerDefaults.TwoFactorScheme);
            identity.AddClaim(new Claim(Claims.Subject, user.Id.ToString()));
            identity.AddClaim(new Claim(AuthServerClaims.TenantId, user.TenantId.ToString()));
            identity.AddClaim(new Claim(Options.ClaimsIdentity.SecurityStampClaimType, await UserManager.GetSecurityStampAsync(user)));
            identity.AddClaim(new Claim(PersistentClaim, isPersistent ? "true" : "false"));
            identity.AddClaim(new Claim(Claims.AuthenticationMethodReference, firstMethod));
            if (connectionId is { } id)
                identity.AddClaim(new Claim(ConnectionClaim, id.ToString()));
            await Context.SignInAsync(AuthServerDefaults.TwoFactorScheme, new ClaimsPrincipal(identity),
                new AuthenticationProperties { IsPersistent = false, AllowRefresh = false });
            return false;
        }

        await SignInWithMethodsAsync(user, isPersistent, [firstMethod], connectionId);
        return true;
    }

    private Task SignInWithMethodsAsync(User user, bool isPersistent, IEnumerable<string> methods, Guid? connectionId) =>
        SignInWithClaimsAsync(user, isPersistent, connectionId is { } id
            ? [.. AuthenticationMethods.ClaimsFor(methods), new Claim(ConnectionClaim, id.ToString())]
            : AuthenticationMethods.ClaimsFor(methods));

    /// <summary>
    /// A sign-in through a connection's identity provider, whose answer was checked (ADR-0030): whom it's about, linked or created if
    /// need be (<see cref="ExternalLoginService.ResolveAsync"/>), then a session, or the second step as after a password. The step is
    /// skipped when the provider says it asked for a second factor and the connection trusts it for that. Refused, it records
    /// <c>user.sign_in_failed</c>.
    /// </summary>
    internal async Task<ProviderSignIn> SignInWithProviderAsync(ConnectionDetails connection, UpstreamAnswer answer, bool isPersistent)
    {
        ArgumentNullException.ThrowIfNull(connection);
        ArgumentNullException.ThrowIfNull(answer);

        var signIn = await _externalLogins.ResolveAsync(connection, answer.Identity);
        if (signIn is not { Refusal: null, User: { } user })
        {
            await RecordProviderRefusalAsync(connection.Id, signIn.Refusal!, signIn.User);
            return new ProviderSignIn(ProviderOutcome.Refused, signIn.User, signIn.Refusal);
        }

        if (connection.TrustsSecondFactor && answer.SecondFactor)
            await SignInWithMethodsAsync(user, isPersistent, [AuthenticationMethods.Federated, AuthenticationMethods.MultipleFactors], connection.Id);
        else if (!await SignInOrTwoFactorAsync(user, isPersistent, AuthenticationMethods.Federated, connection.Id))
            return new ProviderSignIn(ProviderOutcome.SecondStep, user);
        return new ProviderSignIn(ProviderOutcome.Succeeded, user);
    }

    /// <summary>
    /// A sign-in with an address and a password that the connection's directory checks (ADR-0035), then as
    /// <see cref="SignInWithProviderAsync"/>. ADR-0023's limits come first, as for a password that is checked here.
    /// </summary>
    internal async Task<ProviderSignIn> SignInWithDirectoryAsync(ConnectionDetails connection, string address, string password, bool isPersistent)
    {
        ArgumentNullException.ThrowIfNull(connection);

        using var turn = await EnterDirectoryAsync(address);
        if (turn.IsRefused)
            return new ProviderSignIn(ProviderOutcome.RateLimited);

        var (result, current) = await Directory.AskAsync(connection, address, password);
        if (result.Answer is { } answer)
        {
            var signIn = await SignInWithProviderAsync(current, answer, isPersistent);
            if (signIn.Outcome is ProviderOutcome.Refused)
                turn.CountFailure();
            return signIn;
        }

        // A directory that is down is nobody's doing, so no limit stops who goes on: one event says it, not one for each attempt.
        var isDown = result.Outcome is UpstreamOutcome.Unreachable;
        if (!isDown)
            turn.CountFailure();
        if (!isDown || Limits.IsFirstUnreachable(connection.Id))
            await RecordProviderRefusalAsync(connection.Id, AuditReasons.ProviderRefused, error: result.Error);
        return new ProviderSignIn(isDown ? ProviderOutcome.Unreachable : ProviderOutcome.Unknown);
    }

    /// <summary>
    /// Before a password goes to a directory: ADR-0023's limits. The address counts as one however many spaces were typed around it, as in
    /// the search.
    /// </summary>
    internal Task<LimitedTurn> EnterDirectoryAsync(string address)
    {
        ArgumentNullException.ThrowIfNull(address);
        return Limits.EnterDirectorySignInAsync(NormalizedAddress(address.Trim()));
    }

    // What can't be normalized (too long, or a character that isn't one) is nobody's address: all of it counts as the same one.
    private string NormalizedAddress(string address)
    {
        if (address.Length > LdapProvider.MaxAddressLength)
            return string.Empty;

        try
        {
            return UserManager.NormalizeName(address);
        }
        catch (ArgumentException)
        {
            return string.Empty;
        }
    }

    /// <summary>Records that a provider's answer signed no one in, and why. Never the provider's text, nor its id for the person.</summary>
    /// <param name="error">An OAuth error code, one of SAML's statuses, or <c>unreachable</c>.</param>
    /// <param name="actor">Nobody known by default; an administrator who links their own account is.</param>
    internal Task RecordProviderRefusalAsync(Guid connectionId, string reason, User? user = null, string? error = null, AuditActor? actor = null)
    {
        var data = new Dictionary<string, string> { [ExternalLoginService.ConnectionIdData] = connectionId.ToString() };
        if (error is not null)
            data["error"] = error;
        return _audit.RecordAsync(new AuditRecord(
            AuditActions.UserSignInFailed, user is null ? null : AuditSubject.User(user.Id), reason, Actor: actor ?? AuditActor.Anonymous, Data: data));
    }

    /// <summary>
    /// The user between their first step, a password or their identity provider, and their second factor, if this browser holds that step in this tenant, it hasn't expired,
    /// their security stamp hasn't changed since, and they may still sign in.
    /// </summary>
    public async Task<TwoFactorUser?> GetTwoFactorUserAsync()
    {
        var result = await Context.AuthenticateAsync(AuthServerDefaults.TwoFactorScheme);
        if (result.Principal is not { } principal
            || _tenantContext.Current is not { } tenant
            || principal.FindFirst(AuthServerClaims.TenantId)?.Value != tenant.Id.ToString()
            || !Guid.TryParse(principal.FindFirst(Claims.Subject)?.Value, out var userId)
            || await UserManager.FindByIdAsync(userId.ToString()) is not { } user
            || principal.FindFirst(Options.ClaimsIdentity.SecurityStampClaimType)?.Value != await UserManager.GetSecurityStampAsync(user)
            || !await CanSignInAsync(user))
            return null;

        // A step begun before the method was kept came from a password: there was nothing else.
        return new TwoFactorUser(
            user, principal.FindFirst(PersistentClaim)?.Value == "true",
            principal.FindFirst(Claims.AuthenticationMethodReference)?.Value ?? AuthenticationMethods.Password,
            Guid.TryParse(principal.FindFirst(ConnectionClaim)?.Value, out var connectionId) ? connectionId : null);
    }

    /// <summary>
    /// The second step: a code from the user's authenticator app or a recovery code (<see cref="AuthenticatorService.CheckAsync"/>).
    /// Accepted, it opens the session, with <c>amr</c> <c>pwd otp mfa</c> or <c>pwd mfa</c>, or with <c>fed</c> first when the first step
    /// was an identity provider's (ADR-0030). Refused, it records
    /// <c>user.sign_in_failed</c> (<c>wrong_code</c>, <c>codes_blocked</c>, <c>locked_out</c>), and <c>user.locked_out</c> for the
    /// code that locks the account. ADR-0023's limits per IP address come first, and a refused code counts there too.
    /// </summary>
    public async Task<SecondStep> SignInWithCodeAsync(string? code)
    {
        using var turn = await Limits.EnterSignInAsync(normalizedEmail: null);
        if (turn.IsRefused)
            return SecondStep.RateLimited;

        var outcome = await CheckCodeAsync(code);
        if (outcome is SecondStep.Wrong or SecondStep.Blocked or SecondStep.LockedOut)
            turn.CountFailure();
        return outcome;
    }

    private async Task<SecondStep> CheckCodeAsync(string? code)
    {
        if (await GetTwoFactorUserAsync() is not { } pending)
            return SecondStep.Expired;
        var user = pending.User;
        if (!user.TwoFactorEnabled)
            return SecondStep.NeedsSetup;

        var check = await _authenticators.CheckAsync(user, code);
        if (check.Succeeded)
        {
            await Context.SignOutAsync(AuthServerDefaults.TwoFactorScheme);
            var methods = check.Method == AuthenticatorService.OneTimePassword
                ? AuthenticationMethods.WithCode(pending.FirstMethod)
                : AuthenticationMethods.WithRecoveryCode(pending.FirstMethod);
            await SignInWithMethodsAsync(user, pending.IsPersistent, methods, pending.ConnectionId);
            return SecondStep.Succeeded;
        }

        // The password was reset, or the user disabled, while the code waited: this step ended, as if its cookie had come later.
        if (check.Outcome == CodeOutcome.Stale)
            return SecondStep.Expired;

        var reason = check.Outcome switch
        {
            CodeOutcome.Blocked => AuditReasons.CodesBlocked,
            CodeOutcome.LockedOut when !check.LockedNow => AuditReasons.LockedOut,
            _ => AuditReasons.WrongCode,
        };
        var subject = AuditSubject.User(user.Id);
        await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignInFailed, subject, reason, Actor: AuditActor.Anonymous));
        if (check.LockedNow)
            await _audit.RecordAsync(new AuditRecord(AuditActions.UserLockedOut, subject, Actor: AuditActor.Anonymous));

        return check.Outcome switch
        {
            CodeOutcome.Blocked => SecondStep.Blocked,
            CodeOutcome.LockedOut => SecondStep.LockedOut,
            _ => SecondStep.Wrong,
        };
    }

    /// <summary>
    /// A sign-in with a passkey (ADR-0026), which names the user by itself: from the sign-in page, a complete sign-in with <c>amr</c>
    /// <c>pop mfa</c>; with <paramref name="secondStep"/>, the second step of the sign-in this browser holds, whose user it must be,
    /// with <c>pwd pop mfa</c> or <c>fed pop mfa</c>. Refused, it records <c>user.sign_in_failed</c> (<c>passkey_refused</c>, without a subject unless the
    /// password named the user, or <c>disabled</c>), and counts for the IP address (ADR-0023), never toward a lockout: a signature
    /// can't be guessed, and anyone could lock an account. Nor does a lockout or a blocked password stop it: both protect the
    /// password, and their counts stay as they are. A user whose identity provider is the only way in (ADR-0030) uses it as a second step
    /// only.
    /// </summary>
    /// <param name="isPersistent">"Keep me signed in"; the second step takes the password's.</param>
    internal async Task<PasskeySignIn> SignInWithPasskeyAsync(string? credential, string? challenge, bool isPersistent, bool secondStep)
    {
        using var turn = await Limits.EnterSignInAsync(normalizedEmail: null);
        if (turn.IsRefused)
            return new PasskeySignIn(PasskeyOutcome.RateLimited);

        var signIn = await CheckPasskeyAsync(credential, challenge, isPersistent, secondStep);
        if (signIn.Outcome is PasskeyOutcome.Refused)
            turn.CountFailure();
        return signIn;
    }

    private async Task<PasskeySignIn> CheckPasskeyAsync(string? credential, string? challenge, bool isPersistent, bool secondStep)
    {
        var pending = secondStep ? await GetTwoFactorUserAsync() : null;
        if (secondStep && pending is null)
            return new PasskeySignIn(PasskeyOutcome.Expired);
        var stamp = pending?.User.SecurityStamp;

        if (await Ceremonies.CheckSignInAsync(credential, challenge) is not { } answer || (pending is not null && pending.User.Id != answer.User.Id))
            return await RefusePasskeyAsync(AuditReasons.PasskeyRefused, pending?.User);

        var user = answer.User;
        switch (await _passkeys.UseAsync(user, answer.Passkey, answer.ChallengeMadeAt, stamp))
        {
            case PasskeyUse.Spent:
                return await RefusePasskeyAsync(AuditReasons.PasskeyRefused, pending?.User);
            case PasskeyUse.Disabled:
                return await RefusePasskeyAsync(AuditReasons.Disabled, user);
            case PasskeyUse.Stale:
                return new PasskeySignIn(PasskeyOutcome.Expired);
        }

        if (!secondStep && await _connections.IsOnlyWayInAsync(user, Context.RequestAborted))
            return await RefusePasskeyAsync(AuditReasons.ProviderRequired, user);

        // The user as read again with their passkey. Not disabled, so what's left is their address, as after a right password.
        if (!await CanSignInAsync(user))
        {
            await RefusePasskeyAsync(AuditReasons.EmailUnconfirmed, user);
            return new PasskeySignIn(PasskeyOutcome.EmailUnconfirmed, user);
        }

        if (secondStep)
            await Context.SignOutAsync(AuthServerDefaults.TwoFactorScheme);
        await SignInWithMethodsAsync(user, pending?.IsPersistent ?? isPersistent,
            pending is null ? AuthenticationMethods.Passkey : AuthenticationMethods.WithPasskey(pending.FirstMethod), pending?.ConnectionId);
        return new PasskeySignIn(PasskeyOutcome.Succeeded);
    }

    private async Task<PasskeySignIn> RefusePasskeyAsync(string reason, User? user)
    {
        await _audit.RecordAsync(new AuditRecord(
            AuditActions.UserSignInFailed, user is null ? null : AuditSubject.User(user.Id), reason, Actor: AuditActor.Anonymous));
        return new PasskeySignIn(PasskeyOutcome.Refused);
    }

    /// <summary>
    /// Setting up an authenticator app at sign-in, for a user who needs one (<see cref="MfaRequirement"/>) and has none: a code from the new
    /// <paramref name="key"/> stores it (<see cref="AuthenticatorService.EnableAsync"/>) and opens the session, with <c>amr</c>
    /// <c>pwd otp mfa</c>, or <c>fed otp mfa</c>. The recovery codes come back, to be shown once. A key set up since the password step, in another
    /// browser, is never replaced from here: the user types a code from it. Nor can a user who has a passkey set one up here: only
    /// their password was proven (ADR-0026). Limited as <see cref="SignInWithCodeAsync"/> is.
    /// </summary>
    public async Task<(SecondStep Outcome, IReadOnlyList<string> RecoveryCodes)> SetUpAndSignInAsync(string key, string? code)
    {
        using var turn = await Limits.EnterSignInAsync(normalizedEmail: null);
        if (turn.IsRefused)
            return (SecondStep.RateLimited, []);

        var setup = await SetUpAsync(key, code);
        if (setup.Outcome is SecondStep.Wrong or SecondStep.LockedOut)
            turn.CountFailure();
        return setup;
    }

    private async Task<(SecondStep Outcome, IReadOnlyList<string> RecoveryCodes)> SetUpAsync(string key, string? code)
    {
        if (await GetTwoFactorUserAsync() is not { } pending || !MfaRequirement.AppliesTo(_tenantContext.Current, pending.User))
            return (SecondStep.Expired, []);
        var user = pending.User;
        if (user.TwoFactorEnabled)
            return (SecondStep.AlreadySetUp, []);
        if (await UserManager.IsLockedOutAsync(user))
            return (SecondStep.LockedOut, []);

        // All of it is checked again under the user's lock: a setup in another browser may have just finished.
        var setup = await _authenticators.EnableAsync(user, key, code, keptSessionId: null, replace: false);
        if (!setup.Succeeded)
        {
            return (setup.Outcome switch
            {
                SetupOutcome.AlreadySetUp => SecondStep.AlreadySetUp,
                SetupOutcome.LockedOut => SecondStep.LockedOut,
                SetupOutcome.Stale => SecondStep.Expired,
                _ => SecondStep.Wrong,
            }, []);
        }

        await Context.SignOutAsync(AuthServerDefaults.TwoFactorScheme);
        await SignInWithMethodsAsync(user, pending.IsPersistent, AuthenticationMethods.WithCode(pending.FirstMethod), pending.ConnectionId);
        return (SecondStep.Succeeded, setup.RecoveryCodes);
    }

    public override async Task<User?> GetTwoFactorAuthenticationUserAsync() => (await GetTwoFactorUserAsync())?.User;

    public override async Task<IdentitySignInResult> TwoFactorAuthenticatorSignInAsync(string code, bool isPersistent, bool rememberClient) =>
        AuthenticatorService.IsAuthenticatorCode(code, out _) ? ToIdentityResult(await SignInWithCodeAsync(code)) : IdentitySignInResult.Failed;

    public override async Task<IdentitySignInResult> TwoFactorRecoveryCodeSignInAsync(string recoveryCode) =>
        AuthenticatorService.IsAuthenticatorCode(recoveryCode, out _) ? IdentitySignInResult.Failed : ToIdentityResult(await SignInWithCodeAsync(recoveryCode));

    public override Task<IdentitySignInResult> TwoFactorSignInAsync(string provider, string code, bool isPersistent, bool rememberClient) =>
        provider == AuthenticatorService.TokenProvider
            ? TwoFactorAuthenticatorSignInAsync(code, isPersistent, rememberClient)
            : throw new NotSupportedException("AuthServer's second factor is an authenticator app or a recovery code.");

    /// <summary>No browser is remembered: every sign-in asks for the second factor (ADR-0021).</summary>
    public override Task<bool> IsTwoFactorClientRememberedAsync(User user) => Task.FromResult(false);

    public override Task RememberTwoFactorClientAsync(User user) =>
        throw new NotSupportedException("AuthServer remembers no browser for the second factor (ADR-0021).");

    public override Task ForgetTwoFactorClientAsync() => Task.CompletedTask;

    /// <summary>Two-factor is on when the user turned it on, even if the key can't be read: then only recovery codes work.</summary>
    public override Task<bool> IsTwoFactorEnabledAsync(User user) => Task.FromResult(user.TwoFactorEnabled);

    // Identity's own passkey methods stay refused (ADR-0026): they keep their state in its two-factor scheme, a host app's if it
    // exists, follow the app-wide IdentityPasskeyOptions, and would take the same answer twice.
    public override Task<string> MakePasskeyCreationOptionsAsync(PasskeyUserEntity userEntity) => throw NoPasskeys();

    public override Task<string> MakePasskeyRequestOptionsAsync(User? user) => throw NoPasskeys();

    public override Task<PasskeyAttestationResult> PerformPasskeyAttestationAsync(string credentialJson) => throw NoPasskeys();

    public override Task<PasskeyAssertionResult<User>> PerformPasskeyAssertionAsync(string credentialJson) => throw NoPasskeys();

    public override Task<IdentitySignInResult> PasskeySignInAsync(string credentialJson) => throw NoPasskeys();

    private static NotSupportedException NoPasskeys() => new("AuthServer signs in with passkeys through its own pages (ADR-0026).");

    internal static IdentitySignInResult ToIdentityResult(SecondStep outcome) => outcome switch
    {
        SecondStep.Succeeded => IdentitySignInResult.Success,
        SecondStep.LockedOut => IdentitySignInResult.LockedOut,
        SecondStep.RateLimited => RateLimited,
        _ => IdentitySignInResult.Failed,
    };

    /// <summary>
    /// Whether <paramref name="signIn"/>, a session or a token's, still counts for the user: not disabled, email confirmed, and not
    /// locked out if a password opened it. A lockout protects the password: it stops neither a passkey (ADR-0026) nor an identity
    /// provider (ADR-0030), or anyone could keep a user out of their apps by typing wrong passwords.
    /// </summary>
    public async Task<bool> IsAllowedAsync(User user, ClaimsPrincipal? signIn) =>
        await CanSignInAsync(user) && !(AuthenticationMethods.IncludePassword(signIn) && await UserManager.IsLockedOutAsync(user));

    /// <summary>A disabled user can't sign in, whatever else holds: Identity's checks run only for the others.</summary>
    public override async Task<bool> CanSignInAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);
        return user.DisabledAt is null && await base.CanSignInAsync(user);
    }

    /// <summary>
    /// Every successful sign-in ends up here. It replaces the browser's current session, if any, with a new one, and puts the
    /// session's id (<c>sid</c>) and sign-in time (<c>auth_time</c>) into the cookie.
    /// </summary>
    public override async Task SignInWithClaimsAsync(User user, AuthenticationProperties? authenticationProperties, IEnumerable<Claim> additionalClaims)
    {
        await EndCurrentSessionAsync();

        var claims = additionalClaims.ToList();
        var methods = claims.Where(claim => claim.Type == Claims.AuthenticationMethodReference).Select(claim => claim.Value).ToList();
        var session = await _sessions.StartAsync(user, methods, Context.RequestAborted);

        var connectionId = claims.Find(claim => claim.Type == ConnectionClaim)?.Value;
        claims.RemoveAll(claim => claim.Type is ServerSessions.SessionIdClaim or Claims.AuthenticationTime or ConnectionClaim);
        claims.Add(new Claim(ServerSessions.SessionIdClaim, session.Id.ToString()));
        claims.Add(AuthenticationTime.CreateClaim(session.CreatedAt));

        // Recorded before the cookie is set: a sign-in that couldn't be recorded doesn't happen.
        _audit.Identify(AuditActor.User(user.Id));
        var data = new Dictionary<string, string> { ["session_id"] = session.Id.ToString(), ["amr"] = string.Join(' ', methods) };
        if (connectionId is not null)
            data[ExternalLoginService.ConnectionIdData] = connectionId;
        await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignedIn, AuditSubject.User(user.Id), Data: data));

        await base.SignInWithClaimsAsync(user, authenticationProperties, claims);
        ServerSessions.HasSignedIn(Context);
    }

    /// <summary>
    /// Issues this browser's cookie again after the user's security stamp changed in this request (a password change, ADR-0014), in
    /// the same session: its <c>sid</c>, sign-in time and methods stay, and the new stamp keeps it past the stamp check. Identity's
    /// own would open a new session, through <see cref="SignInWithClaimsAsync"/>. Does nothing unless the request's session cookie is
    /// <paramref name="user"/>'s and names a session.
    /// </summary>
    public override async Task RefreshSignInAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);

        var current = await Context.AuthenticateAsync(AuthenticationScheme);
        if (current is not { Succeeded: true, Principal: { } principal }
            || UserManager.GetUserId(principal) != user.Id.ToString()
            || ServerSessions.SessionId(principal) is null)
            return;

        var kept = principal.Claims
            .Where(claim => claim.Type is ServerSessions.SessionIdClaim or Claims.AuthenticationTime or Claims.AuthenticationMethodReference
                or ClaimTypes.AuthenticationMethod)
            .Select(claim => new Claim(claim.Type, claim.Value, claim.ValueType))
            .ToList();
        await base.SignInWithClaimsAsync(user, current.Properties, kept);
        ServerSessions.HasSignedIn(Context);
    }

    /// <summary>
    /// Ends the browser's session on the server, so a copy of its cookie stops working too, then deletes the cookie, and the step to
    /// a second factor if there's one. Only the server's own: Identity's would also sign out of its external and two-factor schemes,
    /// which belong to the host app if they exist.
    /// </summary>
    public override async Task SignOutAsync()
    {
        await Context.SignOutAsync(AuthServerDefaults.TwoFactorScheme);

        if (await EndCurrentSessionAsync() is { } ended)
        {
            var userId = UserManager.GetUserId(ended.Principal);
            if (Guid.TryParse(userId, out var id))
            {
                _audit.Identify(AuditActor.User(id));
                await _audit.RecordAsync(new AuditRecord(AuditActions.UserSignedOut, AuditSubject.User(id),
                    Data: new Dictionary<string, string> { ["session_id"] = ended.SessionId.ToString() }));
            }
        }

        await Context.SignOutAsync(AuthenticationScheme);
    }

    // Authenticates the cookie: never reached from inside the cookie's own validation, where that would wait on itself
    // (SessionStampValidator ends sessions without signing out through here). Returns the session it ended, if there was one.
    private async Task<(Guid SessionId, ClaimsPrincipal Principal)?> EndCurrentSessionAsync()
    {
        var current = await Context.AuthenticateAsync(AuthenticationScheme);
        if (current.Principal is not { } principal || ServerSessions.SessionId(principal) is not { } sessionId)
            return null;

        await _sessions.EndAsync(sessionId, Context.RequestAborted);
        return (sessionId, principal);
    }
}

/// <summary>The user between their first step and their second factor (ADR-0021).</summary>
/// <param name="IsPersistent">"Keep me signed in" was ticked with the first step.</param>
/// <param name="FirstMethod">How the first step proved who they are, as <c>amr</c> writes it: <c>pwd</c>, or <c>fed</c> (ADR-0030).</param>
/// <param name="ConnectionId">The connection whose identity provider signed them in, with <c>fed</c>.</param>
public sealed record TwoFactorUser(User User, bool IsPersistent, string FirstMethod, Guid? ConnectionId = null);

/// <summary>How a sign-in through an identity provider went, once its answer was accepted (ADR-0030).</summary>
internal enum ProviderOutcome
{
    /// <summary>The session is open.</summary>
    Succeeded,

    /// <summary>The second factor comes next, as after a password.</summary>
    SecondStep,

    /// <summary>The provider vouched for them, and they can't sign in here.</summary>
    Refused,

    /// <summary>The directory doesn't know them by this password, or wasn't asked (ADR-0035). One answer, whatever the reason.</summary>
    Unknown,

    /// <summary>The directory couldn't be called.</summary>
    Unreachable,

    /// <summary>Too many attempts already (ADR-0023): nothing was sent. The response's status is set to 429.</summary>
    RateLimited,
}

/// <param name="User">Whom it's about, when that's known.</param>
/// <param name="Refusal">One of <see cref="AuditReasons"/>.</param>
internal sealed record ProviderSignIn(ProviderOutcome Outcome, User? User = null, string? Refusal = null);

/// <summary>How the second step of a sign-in went (ADR-0021).</summary>
public enum SecondStep
{
    /// <summary>The session is open.</summary>
    Succeeded,

    /// <summary>A wrong or reused code, or not a code: one answer for all.</summary>
    Wrong,

    /// <summary>Too many wrong codes from the authenticator in a row: a recovery code still works.</summary>
    Blocked,

    LockedOut,

    /// <summary>No step to a second factor in this browser, or it expired or no longer holds: sign in again.</summary>
    Expired,

    /// <summary>The user has no authenticator app, and needs a second factor: set one up, or use their passkey.</summary>
    NeedsSetup,

    /// <summary>The user already has an authenticator app, or a passkey: use that.</summary>
    AlreadySetUp,

    /// <summary>A limit was reached (ADR-0023): nothing was checked. The response's status is set to 429.</summary>
    RateLimited,
}

/// <summary>How a sign-in with a passkey went (ADR-0026).</summary>
internal enum PasskeyOutcome
{
    /// <summary>The session is open.</summary>
    Succeeded,

    /// <summary>One answer for every refusal: unknown, another tenant's, already used, a disabled user, a page left open too long.</summary>
    Refused,

    /// <summary>The right passkey, for an account whose address isn't confirmed.</summary>
    EmailUnconfirmed,

    /// <summary>The second step this browser held has expired or no longer holds: sign in again.</summary>
    Expired,

    /// <summary>A limit was reached (ADR-0023): nothing was checked. The response's status is set to 429.</summary>
    RateLimited,
}

/// <param name="User">For <see cref="PasskeyOutcome.EmailUnconfirmed"/>: who the passkey proved it is.</param>
internal sealed record PasskeySignIn(PasskeyOutcome Outcome, User? User = null);
