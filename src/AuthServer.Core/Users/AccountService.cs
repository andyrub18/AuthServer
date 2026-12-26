using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Core.Users;

/// <summary>
/// What users change on their own account, from the account pages (ADR-0014). The page checks the user's current password first,
/// with lockout counted. An email change goes through a link instead: <c>ActionTokenService.IssueEmailChangeAsync</c>.
/// </summary>
public sealed class AccountService(UserManager<User> userManager, SessionService sessions, AuditService audit)
{
    /// <summary>The new password was refused: by the password rules (ADR-0024), or the current one no longer matches.</summary>
    public static readonly AdminError PasswordRejected = new("password.rejected", "Choose another password.");

    /// <summary>The one answer for a current password that doesn't match.</summary>
    public const string WrongCurrentPassword = "That isn't your current password.";

    /// <summary>
    /// Changes the user's password. Identity checks the current one and the new one's rules, then saves the hash and a new security
    /// stamp in one update. Every session but <paramref name="keptSessionId"/> then ends, with the user's grants and tokens, and the
    /// caller issues the kept session's cookie again with the new stamp. Records <c>user.password_changed</c>.
    /// </summary>
    public async Task<AdminResult> ChangePasswordAsync(User user, string? currentPassword, string? newPassword, Guid keptSessionId)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (string.IsNullOrEmpty(newPassword))
            return AdminResult.Failure(PasswordRejected with { Message = "Enter a new password." });

        var result = await userManager.ChangePasswordAsync(user, currentPassword ?? string.Empty, newPassword);
        if (!result.Succeeded)
        {
            // Identity's descriptions name the rule, never the password or the user.
            var errors = result.Errors
                .Select(error => error.Code == nameof(IdentityErrorDescriber.PasswordMismatch) ? WrongCurrentPassword : error.Description)
                .ToList();
            return AdminResult.Failure(PasswordRejected with { Message = errors[0] }, errors.Skip(1));
        }

        // The sessions end first: if the event can't be written, whoever else had the account is still signed out.
        await sessions.EndOthersAsync(user, keptSessionId, SessionEndCauses.PasswordChanged);
        await audit.RecordAsync(new AuditRecord(AuditActions.UserPasswordChanged, AuditSubject.User(user.Id)));
        return AdminResult.Success();
    }

    /// <summary>
    /// Saves the language the user picked on a page (ADR-0016), which their emails then use. Records <c>user.updated</c> with
    /// <c>fields</c> <c>language</c>, the user as its actor; nothing when it's already theirs. The caller checks that the tenant
    /// enables it.
    /// </summary>
    public async Task<AdminResult> SetLanguageAsync(User user, string language)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(language);
        if (string.Equals(user.Language, language, StringComparison.Ordinal))
            return AdminResult.Success();

        var previous = user.Language;
        user.Language = language;
        var result = await userManager.UpdateAsync(user);
        if (!result.Succeeded)
        {
            // The user stays tracked: put it back, so no later save in this scope writes the refused value.
            user.Language = previous;
            return AdminResult.Failure("The language couldn't be saved.");
        }

        audit.Identify(AuditActor.User(user.Id));
        await audit.RecordAsync(new AuditRecord(AuditActions.UserUpdated, AuditSubject.User(user.Id),
            Data: new Dictionary<string, string> { ["fields"] = "language" }));
        return AdminResult.Success();
    }
}
