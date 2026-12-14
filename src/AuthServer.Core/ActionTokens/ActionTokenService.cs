using AuthServer.Core.Audit;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.ActionTokens;

public sealed class ActionTokenSettings
{
    /// <summary>How long an email confirmation link works.</summary>
    public TimeSpan EmailVerificationLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>How long an invitation link works.</summary>
    public TimeSpan InvitationLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>How long a link to set a new password works.</summary>
    public TimeSpan PasswordResetLifetime { get; set; } = TimeSpan.FromHours(1);
}

/// <summary>
/// Where the person goes back to once the link is used, and how long the link works.
/// </summary>
/// <param name="ClientId">The client whose app sent the person, checked by the caller (<c>ClientService.FindReturnAsync</c>).</param>
/// <param name="RedirectUri">One of that client's redirect URIs; null for its home URL.</param>
/// <param name="Lifetime">Overrides the purpose's lifetime; at most <see cref="ActionTokenService.MaxLifetime"/>.</param>
public sealed record ActionLinkOptions(string? ClientId = null, string? RedirectUri = null, TimeSpan? Lifetime = null);

/// <summary>A link that's valid now, and whose user it is.</summary>
public sealed record PendingAction(ActionToken Token, User User);

/// <summary>Issues and uses the single-use links sent by email (ADR-0003).</summary>
public sealed class ActionTokenService(
    IActionTokenStore tokens,
    UserManager<User> userManager,
    SessionService sessions,
    AuditService audit,
    TimeProvider timeProvider,
    IOptions<ActionTokenSettings> settings)
{
    /// <summary>The one answer for every link that can't be used: unknown, used, expired, voided, malformed or another tenant's.</summary>
    public const string InvalidLink = "This link is invalid or has expired.";

    /// <summary>The longest a link may work, whoever asks.</summary>
    public static readonly TimeSpan MaxLifetime = TimeSpan.FromDays(30);

    public static readonly AdminError InvalidLinkError = new("link.invalid", InvalidLink);

    /// <summary>The new password was refused; the link wasn't used and still works.</summary>
    public static readonly AdminError PasswordRejected = new("password.rejected", "Choose another password.");

    /// <summary>
    /// The purpose that performs exactly these actions, in any order; null when no purpose does.
    /// </summary>
    public static ActionPurpose? PurposeFor(IEnumerable<string> actions)
    {
        ArgumentNullException.ThrowIfNull(actions);
        var set = actions.ToHashSet(StringComparer.Ordinal);
        foreach (var purpose in Enum.GetValues<ActionPurpose>())
        {
            if (set.SetEquals(ActionsFor(purpose)))
                return purpose;
        }

        return null;
    }

    /// <summary>What a link with this purpose does, in order.</summary>
    public static IReadOnlyList<string> ActionsFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => [UserActions.VerifyEmail],
        ActionPurpose.Invitation => [UserActions.VerifyEmail, UserActions.SetPassword],
        ActionPurpose.PasswordReset => [UserActions.SetPassword],
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    /// <summary>
    /// Issues a link for the user and returns its secret, to put in the link: it's never stored. The user's earlier unused links
    /// with the same purpose stop working.
    /// </summary>
    public async Task<string> IssueAsync(
        User user, ActionPurpose purpose, ActionLinkOptions? options = null, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        options ??= new ActionLinkOptions();
        var lifetime = options.Lifetime ?? LifetimeFor(purpose);
        ArgumentOutOfRangeException.ThrowIfLessThanOrEqual(lifetime, TimeSpan.Zero, nameof(options));
        ArgumentOutOfRangeException.ThrowIfGreaterThan(lifetime, MaxLifetime, nameof(options));
        if (options.RedirectUri is not null && options.ClientId is null)
            throw new ArgumentException("A redirect URI needs its client.", nameof(options));

        var now = timeProvider.GetUtcNow();
        await tokens.DeleteSpentAsync(user.Id, now, cancellationToken);
        await tokens.DeleteUnusedAsync(user.Id, purpose, cancellationToken);

        var secret = ActionTokenSecret.Create();
        ActionTokenSecret.TryHash(secret, out var hash);
        await tokens.AddAsync(new ActionToken
        {
            UserId = user.Id,
            Purpose = purpose,
            Actions = [.. ActionsFor(purpose)],
            TokenHash = hash,
            SecurityStamp = await userManager.GetSecurityStampAsync(user),
            ClientId = options.ClientId,
            RedirectUri = options.RedirectUri,
            CreatedAt = now,
            ExpiresAt = now + lifetime,
        }, cancellationToken);

        await audit.RecordAsync(new AuditRecord(AuditActions.UserLinkIssued, AuditSubject.User(user.Id), ClientId: options.ClientId,
            Data: new Dictionary<string, string> { ["purpose"] = PurposeCode(purpose), ["actions"] = string.Join(' ', ActionsFor(purpose)) }));
        return secret;
    }

    /// <summary>What a link would do, without using it; null when it can't be used.</summary>
    public async Task<PendingAction?> FindAsync(string? secret, CancellationToken cancellationToken = default)
    {
        if (!ActionTokenSecret.TryHash(secret, out var hash))
            return null;

        var token = await tokens.FindUsableAsync(hash, timeProvider.GetUtcNow(), cancellationToken);
        if (token is null || await userManager.FindByIdAsync(token.UserId.ToString()) is not { } user)
            return null;

        // A disabled account's links don't work. Disabling also rotates the stamp, which voids them for good.
        if (user.DisabledAt is not null)
            return null;

        // The stamp changed since the link was sent (password or email change, sign out everywhere): the link is void.
        if (!string.Equals(await userManager.GetSecurityStampAsync(user), token.SecurityStamp, StringComparison.Ordinal))
            return null;

        return new PendingAction(token, user);
    }

    /// <summary>
    /// Uses a link, once, and performs its actions. A link that sets a password needs <paramref name="newPassword"/>: it's checked
    /// before the link is used, so a refused password leaves the link working. Returns the used token, for where to go next.
    /// </summary>
    public async Task<AdminResult<ActionToken>> UseAsync(
        string? secret, string? newPassword = null, CancellationToken cancellationToken = default)
    {
        var pending = await FindAsync(secret, cancellationToken);
        if (pending is null)
            return AdminResult<ActionToken>.Failure(InvalidLinkError);

        if (pending.Token.Actions.Contains(UserActions.SetPassword))
        {
            var refused = await ValidatePasswordAsync(pending.User, newPassword);
            if (refused.Count > 0)
                return AdminResult<ActionToken>.Failure(PasswordRejected with { Message = refused[0] }, refused.Skip(1));
        }

        // Marking it used is the one conditional write: of two clicks at once, only one gets past it.
        if (!await tokens.MarkUsedAsync(pending.Token.Id, timeProvider.GetUtcNow(), cancellationToken))
            return AdminResult<ActionToken>.Failure(InvalidLinkError);

        // Whoever holds the link acts as its user from here on (ADR-0006).
        audit.Identify(AuditActor.User(pending.User.Id));
        foreach (var action in pending.Token.Actions)
        {
            var result = action switch
            {
                UserActions.VerifyEmail => await VerifyEmailAsync(pending),
                UserActions.SetPassword => await SetPasswordAsync(pending, newPassword!, cancellationToken),
                _ => throw new InvalidOperationException($"Unknown action '{action}'."),
            };

            // Identity's descriptions can quote the email address: say what happened without them.
            if (!result.Succeeded)
                return AdminResult<ActionToken>.Failure("The link was used, but your account couldn't be updated. Contact your administrator.");
        }

        return AdminResult<ActionToken>.Success(pending.Token);
    }

    // Identity's password rules, without changing anything. Their descriptions name the rule, never the password or the user.
    private async Task<List<string>> ValidatePasswordAsync(User user, string? password)
    {
        if (string.IsNullOrEmpty(password))
            return ["Enter a password."];

        var errors = new List<string>();
        foreach (var validator in userManager.PasswordValidators)
        {
            var result = await validator.ValidateAsync(userManager, user, password);
            errors.AddRange(result.Errors.Select(error => error.Description));
        }

        return errors;
    }

    private async Task<IdentityResult> VerifyEmailAsync(PendingAction pending)
    {
        var user = pending.User;
        if (user.EmailConfirmed)
            return IdentityResult.Success;

        user.EmailConfirmed = true;
        var result = await userManager.UpdateAsync(user);
        if (result.Succeeded)
            await RecordAsync(AuditActions.UserEmailVerified, pending);
        return result;
    }

    // Identity hashes the password, and the hash and a new stamp are saved in one update: a failure leaves the old password in place,
    // never none. Then the user's sessions end, as for any password change (ADR-0002).
    private async Task<IdentityResult> SetPasswordAsync(PendingAction pending, string password, CancellationToken cancellationToken)
    {
        var user = pending.User;
        var previous = user.PasswordHash;
        user.PasswordHash = userManager.PasswordHasher.HashPassword(user, password);
        var result = await userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
        {
            user.PasswordHash = previous;
            return result;
        }

        // The sessions end first: if the event can't be written, whoever else had the account is still signed out.
        await sessions.EndAllAsync(user, SessionEndCauses.PasswordSet, cancellationToken);
        await RecordAsync(AuditActions.UserPasswordSet, pending);
        return IdentityResult.Success;
    }

    private Task RecordAsync(string action, PendingAction pending) =>
        audit.RecordAsync(new AuditRecord(action, AuditSubject.User(pending.User.Id), ClientId: pending.Token.ClientId,
            Data: new Dictionary<string, string> { ["purpose"] = PurposeCode(pending.Token.Purpose) }));

    // The purpose as audit events name it: snake case, like the rest of their codes.
    private static string PurposeCode(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => "email_verification",
        ActionPurpose.Invitation => "invitation",
        ActionPurpose.PasswordReset => "password_reset",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    private TimeSpan LifetimeFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => settings.Value.EmailVerificationLifetime,
        ActionPurpose.Invitation => settings.Value.InvitationLifetime,
        ActionPurpose.PasswordReset => settings.Value.PasswordResetLifetime,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };
}
