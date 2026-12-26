using AuthServer.Core.Audit;
using AuthServer.Core.Users;

namespace AuthServer.AspNetCore.Identity;

/// <summary>How asking for the password again went.</summary>
internal enum ReauthenticationOutcome
{
    Accepted,
    WrongPassword,

    /// <summary>The user has an authenticator app, and no code came with the password. Nothing was checked or counted.</summary>
    MissingCode,

    WrongCode,

    /// <summary>Too many wrong codes from the authenticator in a row: a recovery code still works (ADR-0021).</summary>
    CodesBlocked,

    LockedOut,

    /// <summary>100 wrong passwords in a row (ADR-0024): waiting changes nothing, only a new password by an emailed link does.</summary>
    PasswordBlocked,

    /// <summary>
    /// The user changed while the check waited its turn: this session has ended, or is about to. The page sends the browser to
    /// sign in, whether what was typed was right or not, and doesn't draw itself again: the user it holds has the new values.
    /// </summary>
    SessionEnded,

    /// <summary>Too many checks wait for this IP address already (ADR-0023): nothing was checked. The response's status is set to 429.</summary>
    RateLimited,
}

/// <param name="WithCode">The user has an authenticator app, so a code was asked with the password.</param>
internal sealed record Reauthentication(ReauthenticationOutcome Outcome, bool WithCode)
{
    public bool Succeeded => Outcome == ReauthenticationOutcome.Accepted;

    public bool SessionEnded => Outcome == ReauthenticationOutcome.SessionEnded;

    /// <summary>
    /// The refusal in the page's language, for the user pages. A wrong password and a wrong code get one answer, so a stolen session
    /// can't tell which was wrong.
    /// </summary>
    public string Message => Outcome switch
    {
        ReauthenticationOutcome.MissingCode => Resources.PageTexts.Common_CodeMissing,
        ReauthenticationOutcome.CodesBlocked => Resources.PageTexts.Common_CodesBlocked,
        ReauthenticationOutcome.LockedOut => Resources.PageTexts.Common_LockedOut,
        ReauthenticationOutcome.PasswordBlocked => Resources.PageTexts.Common_PasswordBlocked,
        ReauthenticationOutcome.RateLimited => Resources.PageTexts.Common_TooManyAttempts,
        _ when WithCode => Resources.PageTexts.Common_WrongPasswordOrCode,
        _ => Resources.PageTexts.Common_WrongCurrentPassword,
    };
}

/// <summary>
/// A signed-in user's own password, asked again before an action: on another administrator in the console (ADR-0011, ADR-0012),
/// or on one's own account (ADR-0014). With an authenticator app, a code from it or a recovery code comes with it (ADR-0021): a
/// stolen session alone can't do these actions, nor a password a browser fills in on a computer left unlocked.
/// </summary>
internal static class CurrentPassword
{
    /// <summary>
    /// Checks the password with Identity, which opens no session, refuses a disabled or locked account, and counts a wrong password
    /// toward lockout; then, if the user has an authenticator app, <paramref name="code"/>, by the second step's rules
    /// (<see cref="AuthenticatorService.CheckAsync"/>). A missing code is refused before anything is checked. A refusal records
    /// <c>user.reauthentication_failed</c> with <paramref name="action"/>, and the other administrator as <c>target</c> when there's
    /// one; <c>user.locked_out</c> when it locks the account, and <c>user.password_blocked</c> when it blocks the password. Neither the password nor the code is kept.
    /// The session behind the request must still stand once both are checked: each check waits for the user's row and reads the user
    /// again (ADR-0022), and going on with a new security stamp would, for example, send a link that a password reset should have voided.
    /// A right password in a session that ended records nothing: a wrong one is still counted and recorded.
    /// The check waits for one of its IP address's places (ADR-0023). Neither the address's failures nor the email address's attempts
    /// count here: it takes a session, and lockout counts it.
    /// </summary>
    public static async Task<Reauthentication> CheckAsync(
        AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit, User user, string? password,
        string? code, string action, Guid? target)
    {
        ArgumentNullException.ThrowIfNull(user);

        var (withCode, stamp) = (user.TwoFactorEnabled, user.SecurityStamp);
        if (withCode && string.IsNullOrWhiteSpace(code))
            return new Reauthentication(ReauthenticationOutcome.MissingCode, withCode);

        using var turn = await signInManager.EnterCheckAsync();
        if (turn.IsRefused)
            return new Reauthentication(ReauthenticationOutcome.RateLimited, withCode);

        var result = await signInManager.CheckPasswordSignInAsync(user, password ?? string.Empty, lockoutOnFailure: true);
        if (!result.Succeeded)
        {
            var lockedNow = AuthServerSignInManager.LockedTheAccount(result);
            var blockedNow = AuthServerSignInManager.BlockedThePassword(result);

            // Sign-in failures' reasons (ADR-0006), which also make the event's outcome a failure.
            var reason = result switch
            {
                { IsNotAllowed: true } => user.DisabledAt is null ? AuditReasons.EmailUnconfirmed : AuditReasons.Disabled,
                _ when AuthServerSignInManager.IsPasswordBlocked(result) => AuditReasons.PasswordBlocked,
                { IsLockedOut: true } when !lockedNow => AuditReasons.LockedOut,
                _ => AuditReasons.WrongPassword,
            };
            await RecordAsync(audit, user, reason, action, target, lockedNow, blockedNow);
        }

        // The stamp changed while this waited: a password or address change, "sign out everywhere", an authenticator set up or removed.
        // (Identity hashing the password again changes it too, and ends the session: the user signs in again.) One answer for a right
        // and a wrong password: a session that has ended learns nothing more.
        if (!string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal))
            return new Reauthentication(ReauthenticationOutcome.SessionEnded, withCode);

        if (!result.Succeeded)
        {
            // Blocked first, on the attempt that did it too: "wait a few minutes" would be the wrong advice.
            var outcome = AuthServerSignInManager.IsPasswordBlocked(result) || AuthServerSignInManager.BlockedThePassword(result)
                ? ReauthenticationOutcome.PasswordBlocked
                : result.IsLockedOut ? ReauthenticationOutcome.LockedOut : ReauthenticationOutcome.WrongPassword;
            return new Reauthentication(outcome, withCode);
        }

        if (!withCode)
            return new Reauthentication(ReauthenticationOutcome.Accepted, withCode);

        var check = await authenticators.CheckAsync(user, code);
        if (check.Succeeded)
            return new Reauthentication(ReauthenticationOutcome.Accepted, withCode);

        if (check.Outcome == CodeOutcome.Stale)
            return new Reauthentication(ReauthenticationOutcome.SessionEnded, withCode);

        var codeReason = check.Outcome switch
        {
            CodeOutcome.Blocked => AuditReasons.CodesBlocked,
            CodeOutcome.LockedOut when !check.LockedNow => AuditReasons.LockedOut,
            _ => AuditReasons.WrongCode,
        };
        await RecordAsync(audit, user, codeReason, action, target, check.LockedNow);
        return new Reauthentication(check.Outcome switch
        {
            CodeOutcome.Blocked => ReauthenticationOutcome.CodesBlocked,
            CodeOutcome.LockedOut => ReauthenticationOutcome.LockedOut,
            _ => ReauthenticationOutcome.WrongCode,
        }, withCode);
    }

    private static async Task RecordAsync(
        AuditService audit, User user, string reason, string action, Guid? target, bool lockedNow, bool blockedNow = false)
    {
        var subject = AuditSubject.User(user.Id);
        var data = new Dictionary<string, string> { ["action"] = action };
        if (target is { } id)
            data["target"] = id.ToString();
        await audit.RecordAsync(new AuditRecord(AuditActions.UserReauthenticationFailed, subject, reason, Data: data));
        if (lockedNow)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserLockedOut, subject));
        if (blockedNow)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserPasswordBlocked, subject));
    }
}
