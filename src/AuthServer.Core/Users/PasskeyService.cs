using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Users;

/// <summary>How adding a passkey went (ADR-0026).</summary>
public enum PasskeyAddition
{
    Added,

    /// <summary>The user has <see cref="PasskeyService.MaxPerUser"/> already.</summary>
    TooMany,

    /// <summary>It was added already: the same answer from the browser twice, or one passkey sent for two users.</summary>
    AlreadyAdded,

    /// <summary>The user was disabled, or their security stamp changed, since the request read them: nothing was stored.</summary>
    Stale,
}

/// <summary>How removing a passkey went (ADR-0026, ADR-0027).</summary>
public enum PasskeyRemoval
{
    Removed,

    /// <summary>The user needs a second factor (<see cref="MfaRequirement"/>), and has no other: nothing was removed.</summary>
    OnlySecondFactor,

    /// <summary>It's gone already, or the user changed since the caller read them: nothing was removed.</summary>
    Stale,
}

/// <summary>How a passkey whose signature is right was taken (ADR-0026).</summary>
public enum PasskeyUse
{
    Accepted,

    /// <summary>Its challenge was made before the passkey's last use, or the passkey is gone: an answer works once.</summary>
    Spent,

    /// <summary>The user is disabled. The passkey isn't marked as used.</summary>
    Disabled,

    /// <summary>The user's security stamp isn't the one the caller asked for. The passkey isn't marked as used.</summary>
    Stale,
}

/// <summary>
/// Users' passkeys (ADR-0026). Identity's handler checks what browsers send; this keeps what it accepted: at most
/// <see cref="MaxPerUser"/> each, an answer that works once, an email when one is added, and other sessions ended when one is removed.
/// Each change runs under the user's lock (<see cref="IUserLockStore"/>). Nothing here counts toward the lockout or a blocked password,
/// or looks at them: those protect the password.
/// </summary>
public sealed partial class PasskeyService(
    UserManager<User> userManager,
    IPasskeyStore passkeys,
    IUserLockStore locks,
    SessionService sessions,
    ITenantContext tenantContext,
    IEmailSender emailSender,
    EmailComposer emailComposer,
    AuditService audit,
    TimeProvider timeProvider,
    ILogger<PasskeyService> logger)
{
    public const int MaxPerUser = 20;

    public const int MaxNameLength = 60;

    /// <summary>The user store's error code when another user of the tenant has the passkey.</summary>
    public const string DuplicateErrorCode = "DuplicatePasskey";

    /// <summary>The user's own name for a passkey, trimmed; null when it's empty, too long or holds control characters.</summary>
    public static string? CleanName(string? name)
    {
        var trimmed = name?.Trim();
        return string.IsNullOrEmpty(trimmed) || trimmed.Length > MaxNameLength || trimmed.Any(char.IsControl) ? null : trimmed;
    }

    /// <summary>The user's passkeys, the oldest first.</summary>
    public Task<IReadOnlyList<PasskeySummary>> ListAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return passkeys.ListAsync(user.Id, cancellationToken);
    }

    /// <summary>How many passkeys the user has.</summary>
    public async Task<int> CountAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return (await passkeys.CountAsync([user.Id], cancellationToken)).GetValueOrDefault(user.Id);
    }

    /// <summary>How many passkeys each of the users has; those who have none may be missing.</summary>
    public Task<IReadOnlyDictionary<Guid, int>> CountAsync(IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken = default) =>
        passkeys.CountAsync(userIds, cancellationToken);

    /// <summary>
    /// Stores a passkey that Identity's handler accepted, under the user's own name for it. The caller asked for their password first.
    /// Tells them by email, at their confirmed address, and records <c>user.passkey_added</c>. Their sessions go on: the password still
    /// works as before.
    /// </summary>
    /// <param name="name">From <see cref="CleanName"/>.</param>
    public async Task<PasskeyAddition> AddAsync(User user, UserPasskeyInfo passkey, string name)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(passkey);
        if (CleanName(name) != name)
            throw new ArgumentException("A passkey's name comes from CleanName.", nameof(name));

        var stamp = user.SecurityStamp;
        var addedAt = timeProvider.GetUtcNow();
        var (outcome, id) = await locks.RunLockedAsync(user, async () =>
        {
            if (IsStale(user, stamp))
                return (PasskeyAddition.Stale, Guid.Empty);
            // The handler looked before the row was held.
            if (await userManager.FindByPasskeyIdAsync(passkey.CredentialId) is not null)
                return (PasskeyAddition.AlreadyAdded, Guid.Empty);
            if (await CountAsync(user) >= MaxPerUser)
                return (PasskeyAddition.TooMany, Guid.Empty);

            passkey.Name = name;
            var saved = await userManager.AddOrUpdatePasskeyAsync(user, passkey);
            // Another user's request, which holds another row, added it since the look above.
            if (saved.Errors.Any(error => error.Code == DuplicateErrorCode))
                return (PasskeyAddition.AlreadyAdded, Guid.Empty);
            Saved(saved);
            var added = await passkeys.FindIdAsync(user.Id, passkey.CredentialId)
                ?? throw new InvalidOperationException("The passkey was not stored.");
            return (PasskeyAddition.Added, added);
        });
        if (outcome is not PasskeyAddition.Added)
            return outcome;

        // It's stored: a caller that hangs up doesn't skip the notice or the event.
        var notice = await AccountNotice.SendAsync(
            emailSender, emailComposer, logger, EmailMessages.PasskeyAdded, user, user.Email, user.EmailConfirmed, addedAt);
        await audit.RecordAsync(new AuditRecord(AuditActions.UserPasskeyAdded, AuditSubject.User(user.Id), Data: new Dictionary<string, string>
        {
            ["passkey_id"] = id.ToString(),
            ["notice"] = notice,
        }));
        return outcome;
    }

    /// <summary>
    /// Takes the answer of a passkey whose signature Identity's handler found right: once, since the handler would take it again.
    /// It's refused when its challenge was made at or before the passkey's last use, decided while holding the user's row, so of two
    /// sent at once one is. A locked-out account, or one whose password is blocked, isn't refused. Whether the user may sign in
    /// otherwise (a confirmed address) is the caller's to check, on <paramref name="user"/> as read again here.
    /// </summary>
    /// <param name="passkey">The handler's answer, with the counter and backup state the passkey sent.</param>
    /// <param name="stamp">The security stamp an earlier step rests on (a password's); null when the passkey is all there is.</param>
    public async Task<PasskeyUse> UseAsync(User user, UserPasskeyInfo passkey, DateTimeOffset challengeMadeAt, string? stamp = null)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(passkey);

        return await locks.RunLockedAsync(user, async () =>
        {
            if (user.DisabledAt is not null)
                return PasskeyUse.Disabled;
            if (stamp is not null && IsStale(user, stamp))
                return PasskeyUse.Stale;

            // Never before its own challenge, which another server whose clock is ahead may have made: the answer would work again.
            var now = timeProvider.GetUtcNow();
            var usedAt = now > challengeMadeAt ? now : challengeMadeAt;
            return await passkeys.FindIdAsync(user.Id, passkey.CredentialId) is { } id
                && await passkeys.TryUseAsync(id, challengeMadeAt, usedAt, passkey.SignCount, passkey.IsBackedUp)
                ? PasskeyUse.Accepted
                : PasskeyUse.Spent;
        });
    }

    /// <summary>
    /// Whether a passkey of the user's is the only second factor they have, and they need one (<see cref="MfaRequirement"/>): they can't
    /// remove it (ADR-0027), or their password alone would do to set up an authenticator app.
    /// </summary>
    public async Task<bool> IsOnlySecondFactorAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return MfaRequirement.AppliesTo(tenantContext.Current, user) && !user.TwoFactorEnabled && await CountAsync(user, cancellationToken) == 1;
    }

    /// <summary>
    /// Removes one of the user's own passkeys, unless it's their only second factor where one is required (ADR-0027): a lost device may
    /// have open sessions, so the stamp changes and every session but <paramref name="keptSessionId"/> ends, with the user's grants and
    /// tokens. Records <c>user.passkey_removed</c>.
    /// </summary>
    public async Task<PasskeyRemoval> RemoveAsync(User user, Guid passkeyId, Guid keptSessionId)
    {
        ArgumentNullException.ThrowIfNull(user);

        var stamp = user.SecurityStamp;
        var outcome = await locks.RunLockedAsync(user, async () =>
        {
            if (IsStale(user, stamp) || await passkeys.FindAsync(user.Id, passkeyId) is not { } passkey)
                return PasskeyRemoval.Stale;
            if (await IsOnlySecondFactorAsync(user))
                return PasskeyRemoval.OnlySecondFactor;

            Saved(await userManager.RemovePasskeyAsync(user, passkey.CredentialId));
            Saved(await userManager.UpdateSecurityStampAsync(user));
            return PasskeyRemoval.Removed;
        });
        if (outcome is not PasskeyRemoval.Removed)
            return outcome;

        await sessions.EndOthersAsync(user, keptSessionId, SessionEndCauses.PasskeyRemoved);
        await RecordRemovedAsync(audit, user, passkeyId);
        return outcome;
    }

    internal static Task RecordRemovedAsync(AuditService audit, User user, Guid passkeyId) =>
        audit.RecordAsync(new AuditRecord(AuditActions.UserPasskeyRemoved, AuditSubject.User(user.Id),
            Data: new Dictionary<string, string> { ["passkey_id"] = passkeyId.ToString() }));

    // As AuthenticatorService's: under the lock, the user carries values that what let the request in doesn't vouch for.
    private static bool IsStale(User user, string? stamp) =>
        user.DisabledAt is not null || !string.Equals(user.SecurityStamp, stamp, StringComparison.Ordinal);

    private static void Saved(IdentityResult result)
    {
        if (!result.Succeeded)
            throw new InvalidOperationException(
                "The user's passkeys could not be saved: " + string.Join(", ", result.Errors.Select(error => error.Code)));
    }
}
