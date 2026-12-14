using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.ActionTokens;

public sealed class ActionTokenSettings
{
    /// <summary>How long an email confirmation link works.</summary>
    public TimeSpan EmailVerificationLifetime { get; set; } = TimeSpan.FromDays(1);
}

/// <summary>A link that's valid now, and whose user it is.</summary>
public sealed record PendingAction(ActionToken Token, User User);

/// <summary>Issues and uses the single-use links sent by email (ADR-0003).</summary>
public sealed class ActionTokenService(
    IActionTokenStore tokens, UserManager<User> userManager, TimeProvider timeProvider, IOptions<ActionTokenSettings> settings)
{
    /// <summary>The one answer for every link that can't be used: unknown, used, expired, voided, malformed or another tenant's.</summary>
    public const string InvalidLink = "This link is invalid or has expired.";

    /// <summary>
    /// Issues a link for the user and returns its secret, to put in the link: it's never stored. The user's earlier unused links
    /// with the same purpose stop working.
    /// </summary>
    public async Task<string> IssueAsync(User user, ActionPurpose purpose, CancellationToken cancellationToken = default)
    {
        var now = timeProvider.GetUtcNow();
        await tokens.DeleteSpentAsync(user.Id, now, cancellationToken);
        await tokens.DeleteUnusedAsync(user.Id, purpose, cancellationToken);

        var secret = ActionTokenSecret.Create();
        ActionTokenSecret.TryHash(secret, out var hash);
        await tokens.AddAsync(new ActionToken
        {
            UserId = user.Id,
            Purpose = purpose,
            Actions = ActionsFor(purpose),
            TokenHash = hash,
            SecurityStamp = await userManager.GetSecurityStampAsync(user),
            CreatedAt = now,
            ExpiresAt = now + LifetimeFor(purpose),
        }, cancellationToken);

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

        // The stamp changed since the link was sent (password or email change, sign out everywhere): the link is void.
        if (!string.Equals(await userManager.GetSecurityStampAsync(user), token.SecurityStamp, StringComparison.Ordinal))
            return null;

        return new PendingAction(token, user);
    }

    /// <summary>Uses a link, once, and performs its actions.</summary>
    public async Task<AdminResult> UseAsync(string? secret, CancellationToken cancellationToken = default)
    {
        var pending = await FindAsync(secret, cancellationToken);

        // Marking it used is the one conditional write: of two clicks at once, only one gets past it.
        if (pending is null || !await tokens.MarkUsedAsync(pending.Token.Id, timeProvider.GetUtcNow(), cancellationToken))
            return AdminResult.Failure(InvalidLink);

        foreach (var action in pending.Token.Actions)
        {
            var result = action switch
            {
                UserActions.VerifyEmail => await VerifyEmailAsync(pending.User),
                _ => throw new InvalidOperationException($"Unknown action '{action}'."),
            };

            // Identity's descriptions can quote the email address: say what happened without them.
            if (!result.Succeeded)
                return AdminResult.Failure("The link was used, but your account couldn't be updated. Contact your administrator.");
        }

        return AdminResult.Success();
    }

    private async Task<IdentityResult> VerifyEmailAsync(User user)
    {
        if (user.EmailConfirmed)
            return IdentityResult.Success;

        user.EmailConfirmed = true;
        return await userManager.UpdateAsync(user);
    }

    private static string[] ActionsFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => [UserActions.VerifyEmail],
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };

    private TimeSpan LifetimeFor(ActionPurpose purpose) => purpose switch
    {
        ActionPurpose.EmailVerification => settings.Value.EmailVerificationLifetime,
        _ => throw new ArgumentOutOfRangeException(nameof(purpose)),
    };
}
