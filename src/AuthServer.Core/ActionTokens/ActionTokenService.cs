using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Directories;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.ActionTokens;

public sealed class ActionTokenSettings
{
    /// <summary>How long an email confirmation link works, and registration's link, which also sets the password (ADR-0019).</summary>
    public TimeSpan EmailVerificationLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>How long an invitation link works.</summary>
    public TimeSpan InvitationLifetime { get; set; } = TimeSpan.FromDays(7);

    /// <summary>How long a link to set a new password works. Links asked for with "forgot password" work this long, whatever their purpose.</summary>
    public TimeSpan PasswordResetLifetime { get; set; } = TimeSpan.FromHours(1);

    /// <summary>How long a link that changes the user's address works (ADR-0014).</summary>
    public TimeSpan EmailChangeLifetime { get; set; } = TimeSpan.FromDays(1);

    /// <summary>
    /// The shortest time between two links of one purpose that a user asks for themselves (ADR-0014): "forgot password", the sign-in
    /// page's new confirmation link, an email change. Zero turns it off. Links that administrators send don't wait.
    /// </summary>
    public TimeSpan LinkRequestInterval { get; set; } = TimeSpan.FromMinutes(5);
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
    ConnectionService connections,
    IDirectoryStore directories,
    AuditService audit,
    IEmailSender emailSender,
    EmailComposer emailComposer,
    ILogger<ActionTokenService> logger,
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

    /// <summary>An email change link's address belongs to another account by the time it's used; the link still works.</summary>
    public static readonly AdminError EmailTaken = new("email.taken", "This address is used by another account.");

    /// <summary>An email change to the address the user already has.</summary>
    public static readonly AdminError SameEmail = new("email.same", "That's already your address.");

    public static readonly AdminError EmailInvalid = new("email.invalid", "The email address is not valid.");

    /// <summary>
    /// The user's identity provider is their only way in (ADR-0031): another address would take them out of the rule, so an administrator
    /// changes it.
    /// </summary>
    public static readonly AdminError EmailManaged = new("email.managed", "The user's organization manages their address.");

    // The purposes an administrator or a client can send. An email change needs a pending address, which only the user gives.
    private static readonly ActionPurpose[] SentByAdministrators = [ActionPurpose.EmailVerification, ActionPurpose.Invitation, ActionPurpose.PasswordReset];

    /// <summary>
    /// The purpose that performs exactly these actions, in any order, among those administrators send; null when none does.
    /// </summary>
    public static ActionPurpose? PurposeFor(IEnumerable<string> actions)
    {
        ArgumentNullException.ThrowIfNull(actions);
        var set = actions.ToHashSet(StringComparer.Ordinal);
        foreach (var purpose in SentByAdministrators)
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
        ActionPurpose.EmailChange => [UserActions.ChangeEmail],
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    /// <summary>
    /// Issues a link for the user and returns its secret, to put in the link: it's never stored. The user's earlier unused links
    /// with the same purpose stop working. An email change goes through <see cref="IssueEmailChangeAsync"/>.
    /// </summary>
    public Task<string> IssueAsync(
        User user, ActionPurpose purpose, ActionLinkOptions? options = null, CancellationToken cancellationToken = default)
    {
        if (purpose == ActionPurpose.EmailChange)
            throw new ArgumentException("An email change link needs its address: use IssueEmailChangeAsync.", nameof(purpose));
        return IssueAsync(user, purpose, options, newEmail: null, cancellationToken);
    }

    /// <summary>
    /// Issues a link that makes <paramref name="newEmail"/> the user's address once it's opened, and returns its secret, for an
    /// email to that address (ADR-0014). Until then the user keeps their address. Whether another account has it isn't checked
    /// here, which would tell the user so: <see cref="UseAsync"/> checks it. Refused with <see cref="EmailManaged"/> to a user whose
    /// identity provider is their only way in (ADR-0031).
    /// </summary>
    public async Task<AdminResult<string>> IssueEmailChangeAsync(User user, string? newEmail, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (await connections.IsOnlyWayInAsync(user, cancellationToken))
            return AdminResult<string>.Failure(EmailManaged);

        newEmail = newEmail?.Trim() ?? string.Empty;
        var errors = UserAdminService.Validate(newEmail, null, null, null, null).Concat(UserAdminService.UserNameErrors(userManager, newEmail)).ToList();
        if (newEmail.Length > MaxEmailLength)
            errors.Add($"The email address is at most {MaxEmailLength} characters long.");
        if (errors.Count > 0)
            return AdminResult<string>.Failure(EmailInvalid with { Message = errors[0] }, errors.Skip(1));

        if (string.Equals(userManager.NormalizeEmail(newEmail), userManager.NormalizeEmail(user.Email), StringComparison.Ordinal))
            return AdminResult<string>.Failure(SameEmail);

        return AdminResult<string>.Success(await IssueAsync(user, ActionPurpose.EmailChange, options: null, newEmail, cancellationToken));
    }

    /// <summary>Identity's limit on an email address's length (its column's).</summary>
    public const int MaxEmailLength = 256;

    /// <summary>
    /// Whether the user may ask for a link of this purpose now (ADR-0014): their latest one, used or not, was issued at least
    /// <see cref="ActionTokenSettings.LinkRequestInterval"/> ago, and their address isn't one that only others can prove
    /// (<see cref="WaitsForAdministratorAsync"/>). Links that administrators send don't ask.
    /// </summary>
    public async Task<bool> MayRequestAsync(User user, ActionPurpose purpose, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (await WaitsForAdministratorAsync(user, cancellationToken))
            return false;

        var interval = settings.Value.LinkRequestInterval;
        if (interval <= TimeSpan.Zero)
            return true;

        var latest = await tokens.LatestCreatedAtAsync(user.Id, purpose, cancellationToken);
        return latest is null || timeProvider.GetUtcNow() - latest.Value >= interval;
    }

    /// <summary>
    /// Whether the user gets no link that they ask for themselves (ADR-0033): a directory manages them, and nobody has proven their address,
    /// which the directory may have chosen. A link sent there would let whoever holds the directory's secret in as the user. An
    /// administrator or a back end sends one, or the tenant's provider proves the address.
    /// </summary>
    public async Task<bool> WaitsForAdministratorAsync(User user, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        return !user.EmailConfirmed && await directories.FindAsync(user.Id, cancellationToken) is not null;
    }

    /// <summary>
    /// Deletes an unused link whose email couldn't be sent (ADR-0014): nobody holds its secret, and it mustn't hold back the next
    /// request through the interval. Its <c>user.link_issued</c> event stays.
    /// </summary>
    public async Task DiscardAsync(string secret, CancellationToken cancellationToken = default)
    {
        if (ActionTokenSecret.TryHash(secret, out var hash))
            await tokens.DeleteUnusedAsync(hash, cancellationToken);
    }

    private async Task<string> IssueAsync(
        User user, ActionPurpose purpose, ActionLinkOptions? options, string? newEmail, CancellationToken cancellationToken)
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
            NewEmail = newEmail,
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

        // Sent before the user's identity provider became their only way in (ADR-0031): it would take them out of the rule.
        if (token.Actions.Contains(UserActions.ChangeEmail) && await connections.IsOnlyWayInAsync(user, cancellationToken))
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

        // Checked when it's used, not when it was asked for: only whoever holds the address learns that it has an account.
        if (pending.Token.Actions.Contains(UserActions.ChangeEmail)
            && await userManager.FindByEmailAsync(pending.Token.NewEmail ?? string.Empty) is { } other && other.Id != pending.User.Id)
            return AdminResult<ActionToken>.Failure(EmailTaken);

        // Marking it used is the one conditional write: of two clicks at once, only one gets past it.
        if (!await tokens.MarkUsedAsync(pending.Token.Id, timeProvider.GetUtcNow(), cancellationToken))
            return AdminResult<ActionToken>.Failure(InvalidLinkError);

        // Whoever holds the link acts as its user from here on (ADR-0006).
        audit.Identify(AuditActor.User(pending.User.Id));
        foreach (var action in pending.Token.Actions)
        {
            var result = action switch
            {
                // Setting the password confirms the address too, in the same save.
                UserActions.VerifyEmail when pending.Token.Actions.Contains(UserActions.SetPassword) => IdentityResult.Success,
                UserActions.VerifyEmail => await VerifyEmailAsync(pending),
                UserActions.SetPassword => await SetPasswordAsync(pending, newPassword!),
                UserActions.ChangeEmail => await ChangeEmailAsync(pending),
                _ => throw new InvalidOperationException($"Unknown action '{action}'."),
            };

            // Identity's descriptions can quote the email address: say what happened without them.
            if (!result.Succeeded)
                return AdminResult<ActionToken>.Failure("The link was used, but your account couldn't be updated. Contact your administrator.");
        }

        return AdminResult<ActionToken>.Success(pending.Token);
    }

    // The password rules (ADR-0024), without changing anything. Their descriptions name the rule, never the password or the user.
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
    // never none. A link that also confirms the address does it in that update: with two, a wrong password counted in between
    // (ADR-0022) would fail the second and leave the link used, the address confirmed and no new password. Then the user's sessions
    // end, as for any password change (ADR-0002). Not cancellable: the password is saved.
    private async Task<IdentityResult> SetPasswordAsync(PendingAction pending, string password)
    {
        var user = pending.User;
        var (previous, wasConfirmed, failures) = (user.PasswordHash, user.EmailConfirmed, user.FailedPasswords);
        var confirms = !wasConfirmed && pending.Token.Actions.Contains(UserActions.VerifyEmail);
        user.PasswordHash = userManager.PasswordHasher.HashPassword(user, password);
        user.EmailConfirmed |= confirms;
        // The way back from a blocked password (ADR-0024). The lockout stays: it ends by itself.
        user.FailedPasswords = 0;
        var result = await userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
        {
            // The user stays tracked: put it back, so no later save in this scope writes the refused values.
            (user.PasswordHash, user.EmailConfirmed, user.FailedPasswords) = (previous, wasConfirmed, failures);
            return result;
        }

        // The sessions end first: if an event can't be written, whoever else had the account is still signed out.
        await sessions.EndAllAsync(user, SessionEndCauses.PasswordSet, CancellationToken.None);
        if (confirms)
            await RecordAsync(AuditActions.UserEmailVerified, pending);
        await RecordAsync(AuditActions.UserPasswordSet, pending);
        return IdentityResult.Success;
    }

    // ADR-0014: one save makes the link's address the user's, confirmed (the link reached it), with the user name and a new security
    // stamp, checked by Identity's validators. Then, as for an administrator's change (ADR-0011) and with nothing cancellable, the
    // sessions end, the old address hears of it, and the event says whether it did.
    private async Task<IdentityResult> ChangeEmailAsync(PendingAction pending)
    {
        var user = pending.User;
        var newEmail = pending.Token.NewEmail ?? throw new InvalidOperationException("An email change link has no address.");
        var (oldEmail, oldNormalizedEmail, oldVerified, oldUserName, oldNormalizedUserName) =
            (user.Email, user.NormalizedEmail, user.EmailConfirmed, user.UserName, user.NormalizedUserName);

        user.Email = newEmail;
        user.UserName = newEmail;
        user.EmailConfirmed = true;
        var result = await userManager.UpdateSecurityStampAsync(user);
        if (!result.Succeeded)
        {
            // The user stays tracked: put it back, so no later save in this scope writes the refused values.
            (user.Email, user.NormalizedEmail, user.EmailConfirmed, user.UserName, user.NormalizedUserName) =
                (oldEmail, oldNormalizedEmail, oldVerified, oldUserName, oldNormalizedUserName);
            return result;
        }

        var data = new Dictionary<string, string>();
        try
        {
            await sessions.EndAllAsync(user, SessionEndCauses.EmailChanged, CancellationToken.None);
        }
        finally
        {
            data["notice"] = await AccountNotice.SendAsync(
                emailSender, emailComposer, logger, EmailMessages.EmailChanged, user, oldEmail, oldVerified, timeProvider.GetUtcNow());
        }

        await audit.RecordAsync(new AuditRecord(AuditActions.UserEmailChanged, AuditSubject.User(user.Id), Data: data));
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
        ActionPurpose.EmailChange => "email_change",
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    /// <summary>How long a link issued with <paramref name="options"/> works: for its email's <c>{{expires}}</c>.</summary>
    public TimeSpan LifetimeOf(ActionPurpose purpose, ActionLinkOptions? options = null) => options?.Lifetime ?? LifetimeFor(purpose);

    private TimeSpan LifetimeFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => settings.Value.EmailVerificationLifetime,
        ActionPurpose.Invitation => settings.Value.InvitationLifetime,
        ActionPurpose.PasswordReset => settings.Value.PasswordResetLifetime,
        ActionPurpose.EmailChange => settings.Value.EmailChangeLifetime,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };
}
