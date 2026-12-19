using AuthServer.Core.Tenancy;

namespace AuthServer.Core.ActionTokens;

/// <summary>
/// A single-use link sent by email (ADR-0003). Only a hash of the link's secret is stored; the row says what the link does,
/// until when, and whether it has been used.
/// </summary>
public sealed class ActionToken : ITenantOwned
{
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public Guid UserId { get; set; }

    public ActionPurpose Purpose { get; set; }

    /// <summary>What using the link does, in order: <see cref="UserActions"/> values.</summary>
    public string[] Actions { get; set; } = [];

    /// <summary>The SHA-256 hash of the link's secret.</summary>
    public byte[] TokenHash { get; set; } = [];

    /// <summary>
    /// The user's security stamp when the link was sent. The link works only while it's still the user's: a password or email change,
    /// or signing out everywhere, voids it, as Identity's own tokens did.
    /// </summary>
    public string SecurityStamp { get; set; } = string.Empty;

    /// <summary>The client whose app the person goes back to afterwards, if the link was sent for one.</summary>
    public string? ClientId { get; set; }

    /// <summary>One of that client's redirect URIs to go back to; null for the client's home URL.</summary>
    public string? RedirectUri { get; set; }

    /// <summary>
    /// The address an <see cref="ActionPurpose.EmailChange"/> link makes the user's, and was sent to (ADR-0014). Set on those links
    /// only, and cleared when the link is used.
    /// </summary>
    public string? NewEmail { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public DateTimeOffset? UsedAt { get; set; }
}

/// <summary>Why a link was sent. A newer link with the same purpose voids the older ones.</summary>
public enum ActionPurpose
{
    /// <summary>
    /// Confirms the email address only: sent by the sign-in page, or by an administrator. Sign-up sends an
    /// <see cref="Invitation"/>, which also sets the password (ADR-0019).
    /// </summary>
    EmailVerification,

    /// <summary>Sets up an account: confirms the email address and sets the first password.</summary>
    Invitation,

    /// <summary>Sets a new password: sent by an administrator, or asked for with "forgot password" (ADR-0014).</summary>
    PasswordReset,

    /// <summary>
    /// Changes the user's address to the one the link was sent to, which it confirms (ADR-0014). Asked for by the user on the account
    /// page; administrators change addresses directly, so the admin API never sends it.
    /// </summary>
    EmailChange,
}

/// <summary>The steps a link performs.</summary>
public static class UserActions
{
    public const string VerifyEmail = "verify_email";

    public const string SetPassword = "set_password";

    public const string ChangeEmail = "change_email";
}

/// <summary>The current tenant's action tokens.</summary>
public interface IActionTokenStore
{
    Task AddAsync(ActionToken token, CancellationToken cancellationToken = default);

    /// <summary>The token with this hash, if it's unused and hasn't expired at <paramref name="now"/>.</summary>
    Task<ActionToken?> FindUsableAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken = default);

    /// <summary>
    /// When the user's latest token with this purpose was issued, used or not; null when they have none.
    /// </summary>
    Task<DateTimeOffset?> LatestCreatedAtAsync(Guid userId, ActionPurpose purpose, CancellationToken cancellationToken = default);

    /// <summary>Deletes the unused token with this hash, if there's one: its link stops working.</summary>
    Task DeleteUnusedAsync(byte[] tokenHash, CancellationToken cancellationToken = default);

    /// <summary>
    /// Marks the token used, if it's still unused and unexpired: true for exactly one caller. Its pending address is cleared.
    /// </summary>
    Task<bool> MarkUsedAsync(Guid id, DateTimeOffset now, CancellationToken cancellationToken = default);

    /// <summary>Deletes the user's unused tokens with this purpose: their links stop working.</summary>
    Task DeleteUnusedAsync(Guid userId, ActionPurpose purpose, CancellationToken cancellationToken = default);

    /// <summary>Deletes the user's tokens that are used or expired at <paramref name="now"/>.</summary>
    Task DeleteSpentAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken = default);
}
