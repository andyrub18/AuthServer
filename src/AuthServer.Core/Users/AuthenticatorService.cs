using System.Globalization;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Core.Users;

/// <summary>How a code from an authenticator app or a recovery code was taken (ADR-0021).</summary>
public enum CodeOutcome
{
    Accepted,

    /// <summary>Wrong, already accepted, or not a code: one answer for all.</summary>
    Wrong,

    /// <summary>A code from the authenticator, refused after <see cref="AuthenticatorService.MaxWrongCodes"/> wrong ones in a row.</summary>
    Blocked,

    LockedOut,

    /// <summary>
    /// The user was disabled, or their security stamp changed, since the request read them: their password, address, second factor
    /// or sessions changed, so what let the request in no longer does. The code wasn't looked at, and nothing was counted.
    /// </summary>
    Stale,
}

/// <param name="Method">For an accepted code: <c>otp</c> (the authenticator) or <c>recovery_code</c>.</param>
/// <param name="LockedNow">This wrong code is the one that locked the account.</param>
public sealed record CodeCheck(CodeOutcome Outcome, string? Method = null, bool LockedNow = false)
{
    public bool Succeeded => Outcome == CodeOutcome.Accepted;
}

/// <summary>How setting up an authenticator app went (ADR-0021).</summary>
public enum SetupOutcome
{
    Enabled,

    /// <summary>The code isn't right for the new key.</summary>
    WrongCode,

    /// <summary>The user has a second factor already, a key or a passkey (ADR-0026), and it wasn't to be replaced.</summary>
    AlreadySetUp,

    LockedOut,

    /// <summary>As <see cref="CodeOutcome.Stale"/>: nothing was stored.</summary>
    Stale,
}

/// <summary>How removing one's own authenticator app went (ADR-0021).</summary>
public enum AuthenticatorRemoval
{
    Removed,

    /// <summary>The user needs a second factor (<see cref="MfaRequirement"/>): nothing was removed. They can replace the app.</summary>
    Required,

    /// <summary>It's gone already, or the user changed since the caller read them (<see cref="CodeOutcome.Stale"/>): nothing was removed.</summary>
    Stale,
}

/// <param name="RecoveryCodes">The new recovery codes, to be shown once; none unless the key was stored.</param>
public sealed record AuthenticatorSetup(SetupOutcome Outcome, IReadOnlyList<string> RecoveryCodes)
{
    public bool Succeeded => Outcome == SetupOutcome.Enabled;

    internal static AuthenticatorSetup Refused(SetupOutcome outcome) => new(outcome, []);
}

/// <summary>
/// Authenticator apps and recovery codes (ADR-0021). Identity checks the codes (its <c>AuthenticatorTokenProvider</c>, registered
/// as <see cref="TokenProvider"/>) and redeems recovery codes; the store keeps the key protected with Data Protection and the
/// recovery codes hashed. This adds what Identity doesn't do: a code accepted once, wrong codes of both kinds counted toward
/// lockout, at most <see cref="MaxWrongCodes"/> wrong ones in a row, and a new key stored only once a code from it is confirmed.
/// Each check and change runs under the user's lock (<see cref="IUserLockStore"/>), so codes sent at once are each counted, and
/// each sees the codes accepted before it. The lock reads the user again, so what the user asks for themselves first compares the
/// security stamp their request came in with: one that waited while the password was reset, or the user disabled, does nothing.
/// </summary>
public sealed class AuthenticatorService(
    UserManager<User> userManager,
    IUserStore<User> store,
    IUserLockStore locks,
    IPasskeyStore passkeys,
    SessionService sessions,
    ITenantContext tenantContext,
    AuditService audit,
    TimeProvider timeProvider)
{
    /// <summary>The name AuthServer registers Identity's <c>AuthenticatorTokenProvider</c> under: not Identity's default, a host app's.</summary>
    public const string TokenProvider = "AuthServer.Authenticator";

    /// <summary>The purpose codes are checked for. Identity's authenticator provider ignores it.</summary>
    internal const string Purpose = "TwoFactor";

    public const int RecoveryCodeCount = 10;

    /// <summary>Wrong codes from the authenticator in a row before its codes are refused: NIST SP 800-63B's ceiling.</summary>
    public const int MaxWrongCodes = 100;

    /// <summary>How long a code already accepted stays refused: longer than the steps Identity accepts (two either side).</summary>
    public static readonly TimeSpan ReuseWindow = TimeSpan.FromMinutes(5);

    /// <summary>The <c>amr</c> of a code from the authenticator, and an accepted check's <see cref="CodeCheck.Method"/>.</summary>
    public const string OneTimePassword = "otp";

    /// <summary>An accepted recovery code's <see cref="CodeCheck.Method"/>. RFC 8176 has no method for it.</summary>
    public const string RecoveryCode = "recovery_code";

    /// <summary>The login provider of AuthServer's own user tokens. The store protects their values with Data Protection.</summary>
    public const string LoginProvider = "[AuthServer]";

    /// <summary>
    /// The codes accepted in the last <see cref="ReuseWindow"/>, and the wrong codes since the last right one:
    /// <see cref="LoginProvider"/>'s token.
    /// </summary>
    internal const string StateTokenName = "AuthenticatorState";

    /// <summary>Identity's own login provider and token names for the key and the recovery codes (its <c>UserStoreBase</c>).</summary>
    public const string IdentityLoginProvider = "[AspNetUserStore]";
    public const string KeyTokenName = "AuthenticatorKey";
    public const string RecoveryCodesTokenName = "RecoveryCodes";

    private IUserAuthenticatorKeyStore<User> KeyStore => (IUserAuthenticatorKeyStore<User>)store;

    private IUserAuthenticationTokenStore<User> TokenStore => (IUserAuthenticationTokenStore<User>)store;

    private IUserLockoutStore<User> LockoutStore => (IUserLockoutStore<User>)store;

    /// <summary>A new key, shown to the user and stored only once a code from it is confirmed.</summary>
    public string NewKey() => userManager.GenerateNewAuthenticatorKey();

    /// <summary>
    /// The URI an authenticator app scans: the tenant's name as its issuer, the user's address as the account. It stays in the page,
    /// drawn as a QR code: never in a URL the server answers, a log or a redirect.
    /// </summary>
    public static string UriFor(string issuer, string account, string key)
    {
        var escapedIssuer = Uri.EscapeDataString(issuer);
        return $"otpauth://totp/{escapedIssuer}:{Uri.EscapeDataString(account)}?secret={key}&issuer={escapedIssuer}&digits=6&period=30";
    }

    /// <summary>A code from an authenticator app: six digits, spaces ignored.</summary>
    public static bool IsAuthenticatorCode(string? code, out string digits)
    {
        digits = new string((code ?? string.Empty).Where(character => !char.IsWhiteSpace(character)).ToArray());
        return digits.Length == 6 && digits.All(char.IsAsciiDigit);
    }

    /// <summary>A recovery code as it is hashed and compared: letters and digits only, upper case.</summary>
    public static string NormalizeRecoveryCode(string? code) =>
        new string((code ?? string.Empty).Where(char.IsAsciiLetterOrDigit).ToArray()).ToUpperInvariant();

    /// <summary>
    /// Whether <paramref name="code"/> comes from <paramref name="key"/>, a new key that isn't stored: nothing is counted or saved.
    /// A setup page checks it before the password and current code, so a recovery code isn't spent on a mistyped new code.
    /// </summary>
    public static async Task<bool> IsRightForNewKeyAsync(User user, string key, string? code) =>
        IsAuthenticatorCode(code, out var digits) && await NewAuthenticatorKey.AcceptsAsync(user, key, digits);

    /// <summary>
    /// Stores <paramref name="key"/> once <paramref name="code"/> is right for it, turns two-factor on and gives ten new recovery
    /// codes, shown once. A key already set up is replaced: until now it, and its codes, kept working. The security stamp changes,
    /// so every session but <paramref name="keptSessionId"/> ends, with the user's grants and tokens: none was opened with this key.
    /// Records <c>user.mfa_enabled</c>.
    /// </summary>
    /// <param name="replace">
    /// Whether a key already set up is replaced. Setting up at sign-in passes false: only the password was proven, so a key set up in
    /// another browser since that step stays, and a user with a passkey uses that instead (ADR-0026).
    /// </param>
    public async Task<AuthenticatorSetup> EnableAsync(User user, string key, string? code, Guid? keptSessionId, bool replace = true)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(key);

        if (!IsAuthenticatorCode(code, out var digits) || !await IsRightForNewKeyAsync(user, key, digits))
            return AuthenticatorSetup.Refused(SetupOutcome.WrongCode);

        // The key, the code just confirmed (it can't open a session again), two-factor and the codes: all saved, or none.
        var stamp = user.SecurityStamp;
        var (replaced, setup) = await locks.RunLockedAsync(user, async () =>
        {
            // First: setting one up elsewhere changed the stamp too.
            var replacing = user.TwoFactorEnabled;
            if (!replace && (replacing || await HasPasskeyAsync(user)))
                return (replacing, AuthenticatorSetup.Refused(SetupOutcome.AlreadySetUp));
            if (IsStale(user, stamp))
                return (replacing, AuthenticatorSetup.Refused(SetupOutcome.Stale));
            if (await userManager.IsLockedOutAsync(user))
                return (replacing, AuthenticatorSetup.Refused(SetupOutcome.LockedOut));

            await KeyStore.SetAuthenticatorKeyAsync(user, key, CancellationToken.None);
            await SetStateAsync(user, State.None.Accepting(digits, timeProvider.GetUtcNow()));
            Saved(await userManager.SetTwoFactorEnabledAsync(user, true));
            IReadOnlyList<string> generated = (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, RecoveryCodeCount))?.ToList()
                ?? throw new InvalidOperationException("Identity gave no recovery codes.");
            return (replacing, new AuthenticatorSetup(SetupOutcome.Enabled, generated));
        });
        if (!setup.Succeeded)
            return setup;

        // The user proved the key: the request acts for them, in ending their other sessions too. Those end before the event is
        // written: if it can't be, whoever else had the account is still signed out.
        audit.Identify(AuditActor.User(user.Id));
        await sessions.EndOthersAsync(user, keptSessionId ?? Guid.Empty, SessionEndCauses.MfaEnabled);
        await audit.RecordAsync(new AuditRecord(AuditActions.UserMfaEnabled, AuditSubject.User(user.Id),
            Data: new Dictionary<string, string> { ["replaced"] = replaced ? "true" : "false" }));
        return setup;
    }

    /// <summary>
    /// Checks a code from the user's authenticator app (six digits) or one of their recovery codes (anything else): at sign-in, or
    /// with the password when it's asked again. A wrong code of either kind counts toward lockout, and a right one resets the
    /// count. A code from the authenticator is accepted once, and refused after <see cref="MaxWrongCodes"/> wrong ones in a row
    /// until a recovery code is used. A user who changed since the caller read them gets <see cref="CodeOutcome.Stale"/>.
    /// Records <c>user.recovery_code_used</c>; the caller records a refusal.
    /// </summary>
    public async Task<CodeCheck> CheckAsync(User user, string? code)
    {
        ArgumentNullException.ThrowIfNull(user);

        var stamp = user.SecurityStamp;
        var check = await locks.RunLockedAsync(user, async () =>
            IsStale(user, stamp) ? new CodeCheck(CodeOutcome.Stale) : await CheckLockedAsync(user, code));
        if (check is { Succeeded: true, Method: RecoveryCode })
        {
            audit.Identify(AuditActor.User(user.Id));
            await audit.RecordAsync(new AuditRecord(AuditActions.UserRecoveryCodeUsed, AuditSubject.User(user.Id),
                Data: new Dictionary<string, string>
                {
                    ["remaining"] = (await userManager.CountRecoveryCodesAsync(user)).ToString(CultureInfo.InvariantCulture),
                }));
        }

        return check;
    }

    // Under the user's lock, with the user read again. The caller checked the user it read (a cookie's stamp, that they may sign in),
    // and the user now carries the new stamp: going on would open a session, or issue a link, that the change was meant to prevent.
    // Every change that ends sessions rotates the stamp; the disabled date is compared in case one ever doesn't.
    private static bool IsStale(User user, string? stamp) =>
        user.DisabledAt is not null || !string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal);

    // Under the user's lock: the counts and the codes accepted are the ones the check before saved.
    private async Task<CodeCheck> CheckLockedAsync(User user, string? code)
    {
        if (await userManager.IsLockedOutAsync(user))
            return new CodeCheck(CodeOutcome.LockedOut);
        if (!user.TwoFactorEnabled)
            return new CodeCheck(CodeOutcome.Wrong);

        var state = await GetStateAsync(user);
        var now = timeProvider.GetUtcNow();
        if (IsAuthenticatorCode(code, out var digits))
        {
            if (state.WrongCodes >= MaxWrongCodes)
                return new CodeCheck(CodeOutcome.Blocked);

            if (!state.WasAccepted(digits, now) && await userManager.VerifyTwoFactorTokenAsync(user, TokenProvider, digits))
                return await AcceptAsync(user, state.Accepting(digits, now), OneTimePassword);

            return await RefuseAsync(user, state with { WrongCodes = state.WrongCodes + 1 });
        }

        var normalized = NormalizeRecoveryCode(code);
        if (normalized.Length > 0 && await RedeemAsync(user, normalized))
            return await AcceptAsync(user, state with { WrongCodes = 0 }, RecoveryCode);

        return await RefuseAsync(user, state);
    }

    /// <summary>How many recovery codes the user has left.</summary>
    public Task<int> RemainingRecoveryCodesAsync(User user) => userManager.CountRecoveryCodesAsync(user);

    /// <summary>
    /// Replaces the user's recovery codes with ten new ones, shown once. Records <c>user.recovery_codes_generated</c>. Null, and the
    /// old codes kept, when the user changed since the caller read them (<see cref="CodeOutcome.Stale"/>).
    /// </summary>
    public async Task<IReadOnlyList<string>?> NewRecoveryCodesAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);

        var stamp = user.SecurityStamp;
        var codes = await locks.RunLockedAsync(user, async () =>
        {
            if (IsStale(user, stamp))
                return null;
            if (!user.TwoFactorEnabled)
                throw new InvalidOperationException("Recovery codes come with an authenticator app: set one up first.");
            return (await userManager.GenerateNewTwoFactorRecoveryCodesAsync(user, RecoveryCodeCount))?.ToList()
                ?? throw new InvalidOperationException("Identity gave no recovery codes.");
        });
        if (codes is null)
            return null;

        await audit.RecordAsync(new AuditRecord(AuditActions.UserRecoveryCodesGenerated, AuditSubject.User(user.Id)));
        return codes;
    }

    /// <summary>
    /// The user removes their own authenticator app, recovery codes and counters, and turns two-factor off; nothing when they have
    /// none, or while they need a second factor (<see cref="MfaRequirement"/>), decided while holding their row: a requirement that
    /// arrives meanwhile counts (ADR-0028). The stamp changes: every session but <paramref name="keptSessionId"/> ends, with the user's
    /// grants and tokens. Their passkeys stay. Records <c>user.mfa_removed</c>.
    /// </summary>
    public async Task<AuthenticatorRemoval> RemoveAsync(User user, Guid keptSessionId)
    {
        ArgumentNullException.ThrowIfNull(user);

        var stamp = user.SecurityStamp;
        var outcome = await locks.RunLockedAsync(user, async () =>
        {
            if (IsStale(user, stamp))
                return AuthenticatorRemoval.Stale;
            if (MfaRequirement.AppliesTo(tenantContext.Current, user))
                return AuthenticatorRemoval.Required;
            return await RemoveLockedAsync(user) ? AuthenticatorRemoval.Removed : AuthenticatorRemoval.Stale;
        });
        if (outcome is not AuthenticatorRemoval.Removed)
            return outcome;

        await sessions.EndOthersAsync(user, keptSessionId, SessionEndCauses.MfaRemoved);
        await audit.RecordAsync(new AuditRecord(AuditActions.UserMfaRemoved, AuditSubject.User(user.Id)));
        return outcome;
    }

    /// <summary>
    /// An administrator's or a client's reset of everything the user signs in with but their password: the authenticator app, its
    /// recovery codes, and every passkey (ADR-0021, ADR-0026). All of the user's sessions end, with their grants and tokens. It
    /// goes ahead whatever changed since the caller read the user: it doesn't rest on their stamp. Records <c>user.mfa_removed</c>,
    /// and <c>user.passkey_removed</c> for each passkey, by whoever the request is. A requirement of the user's own stays (ADR-0028):
    /// they set up an app at their next sign-in.
    /// </summary>
    /// <returns>False when the user had neither: then nothing changes, and their sessions go on.</returns>
    public async Task<bool> ResetAsync(User user)
    {
        ArgumentNullException.ThrowIfNull(user);

        var (app, removedPasskeys) = await locks.RunLockedAsync(user, async () =>
        {
            var (hadApp, removed) = await RemoveAllLockedAsync(user);
            // With the passkeys, not after: if what follows fails, their sessions are refused already, and so is a password step under
            // way, which would find no second factor any more. Removing the app has changed the stamp.
            if (!hadApp && removed.Count > 0)
                Saved(await userManager.UpdateSecurityStampAsync(user));
            return (hadApp, removed);
        });
        if (!app && removedPasskeys.Count == 0)
            return false;

        await sessions.EndAllAsync(user, SessionEndCauses.MfaRemoved, CancellationToken.None);
        if (app)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserMfaRemoved, AuditSubject.User(user.Id)));
        foreach (var passkey in removedPasskeys)
            await PasskeyService.RecordRemovedAsync(audit, user, passkey);
        return true;
    }

    /// <summary>
    /// Under the user's lock: removes their app, its recovery codes and every passkey. The caller changes the stamp, ends the sessions
    /// and records what went.
    /// </summary>
    internal async Task<(bool App, IReadOnlyList<Guid> Passkeys)> RemoveAllLockedAsync(User user)
    {
        var app = await RemoveLockedAsync(user);
        return (app, await passkeys.RemoveAllAsync(user.Id, CancellationToken.None));
    }

    // Under the user's lock.
    private async Task<bool> RemoveLockedAsync(User user)
    {
        if (!user.TwoFactorEnabled)
            return false;

        await TokenStore.RemoveTokenAsync(user, IdentityLoginProvider, KeyTokenName, CancellationToken.None);
        await TokenStore.RemoveTokenAsync(user, IdentityLoginProvider, RecoveryCodesTokenName, CancellationToken.None);
        await TokenStore.RemoveTokenAsync(user, LoginProvider, StateTokenName, CancellationToken.None);
        Saved(await userManager.SetTwoFactorEnabledAsync(user, false));
        return true;
    }

    private async Task<bool> HasPasskeyAsync(User user) =>
        (await passkeys.CountAsync([user.Id], CancellationToken.None)).GetValueOrDefault(user.Id) > 0;

    // Identity redeems it through the store, which compares hashes; a code that can't be saved as spent isn't accepted.
    private async Task<bool> RedeemAsync(User user, string normalized) =>
        (await userManager.RedeemTwoFactorRecoveryCodeAsync(user, normalized)).Succeeded;

    // The codes accepted and the lockout count in one save. A code whose acceptance can't be saved opens nothing.
    private async Task<CodeCheck> AcceptAsync(User user, State state, string method)
    {
        await SetStateAsync(user, state);
        await LockoutStore.ResetAccessFailedCountAsync(user, CancellationToken.None);
        Saved(await userManager.UpdateAsync(user));
        return new CodeCheck(CodeOutcome.Accepted, method);
    }

    // The wrong count and the lockout count in one save (Identity's AccessFailedAsync saves the user). A wrong code that can't be
    // counted gets no answer.
    private async Task<CodeCheck> RefuseAsync(User user, State state)
    {
        await SetStateAsync(user, state);
        Saved(await userManager.AccessFailedAsync(user));
        return await userManager.IsLockedOutAsync(user)
            ? new CodeCheck(CodeOutcome.LockedOut, LockedNow: true)
            : new CodeCheck(CodeOutcome.Wrong);
    }

    private async Task<State> GetStateAsync(User user)
    {
        var json = await TokenStore.GetTokenAsync(user, LoginProvider, StateTokenName, CancellationToken.None);
        return json is null ? State.None : JsonSerializer.Deserialize<State>(json) ?? State.None;
    }

    private Task SetStateAsync(User user, State state) =>
        TokenStore.SetTokenAsync(user, LoginProvider, StateTokenName, JsonSerializer.Serialize(state), CancellationToken.None);

    private static void Saved(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(
                "The user's second factor could not be saved: " + string.Join(", ", result.Errors.Select(error => error.Code)));
    }

    // Every code accepted in the last ReuseWindow, not only the last one: Identity accepts several at a time (two steps either side),
    // so a later code must not let an earlier one in again.
    private sealed record State(IReadOnlyList<AcceptedCode>? Accepted, int WrongCodes)
    {
        public static State None { get; } = new([], 0);

        public bool WasAccepted(string code, DateTimeOffset now) =>
            (Accepted ?? []).Any(accepted => accepted.Code == code && now - accepted.At < ReuseWindow);

        // This code too, and the wrong count back to 0. The codes past the window go: Identity no longer accepts them.
        public State Accepting(string code, DateTimeOffset now) =>
            new([.. (Accepted ?? []).Where(accepted => now - accepted.At < ReuseWindow), new AcceptedCode(code, now)], WrongCodes: 0);
    }

    private sealed record AcceptedCode(string Code, DateTimeOffset At);
}
