using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using IdentitySignInResult = Microsoft.AspNetCore.Identity.SignInResult;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// A signed-in user's own password, asked again before an action: on another administrator in the console (ADR-0011, ADR-0012),
/// or on one's own account (ADR-0014). A stolen session alone can't do these actions.
/// </summary>
internal static class CurrentPassword
{
    /// <summary>The answer when the account is locked, as the sign-in page gives it.</summary>
    internal const string LockedOut = "Too many failed attempts. Try again in a few minutes.";

    /// <summary>
    /// Checks the password with Identity, which opens no session, refuses a disabled or locked account, and counts a wrong password
    /// toward lockout. A refusal records <c>user.reauthentication_failed</c> with <paramref name="action"/>, and the other
    /// administrator as <c>target</c> when there's one; and <c>user.locked_out</c> when it locks the account. The password is never
    /// kept.
    /// </summary>
    public static async Task<IdentitySignInResult> CheckAsync(
        AuthServerSignInManager signInManager, AuditService audit, User user, string? password, string action, Guid? target)
    {
        ArgumentNullException.ThrowIfNull(user);

        var wasLockedOut = await signInManager.UserManager.IsLockedOutAsync(user);
        var result = await signInManager.CheckPasswordSignInAsync(user, password ?? string.Empty, lockoutOnFailure: true);
        if (result.Succeeded)
            return result;

        // Sign-in failures' reasons (ADR-0006), which also make the event's outcome a failure.
        var reason = result switch
        {
            { IsNotAllowed: true } => user.DisabledAt is null ? AuditReasons.EmailUnconfirmed : AuditReasons.Disabled,
            { IsLockedOut: true } when wasLockedOut => AuditReasons.LockedOut,
            _ => AuditReasons.WrongPassword,
        };
        var subject = AuditSubject.User(user.Id);
        var data = new Dictionary<string, string> { ["action"] = action };
        if (target is { } id)
            data["target"] = id.ToString();
        await audit.RecordAsync(new AuditRecord(AuditActions.UserReauthenticationFailed, subject, reason, Data: data));
        if (result.IsLockedOut && !wasLockedOut)
            await audit.RecordAsync(new AuditRecord(AuditActions.UserLockedOut, subject));
        return result;
    }
}
