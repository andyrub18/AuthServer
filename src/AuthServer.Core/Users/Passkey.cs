using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Users;

/// <summary>
/// A user's passkey (ADR-0026): the public half of a key pair that a phone, a computer, a password manager or a security key keeps.
/// Nothing here can sign in. <see cref="PasskeyService"/> adds, uses and removes them.
/// </summary>
public sealed class Passkey : ITenantOwned
{
    /// <summary>AuthServer's own id, for events and URLs: never the credential's id.</summary>
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public Guid UserId { get; set; }

    /// <summary>The id the authenticator chose, unique within the tenant.</summary>
    public byte[] CredentialId { get; set; } = [];

    public byte[] PublicKey { get; set; } = [];

    /// <summary>The authenticator's counter at its last use. Synced passkeys always send 0.</summary>
    public long SignCount { get; set; }

    /// <summary>Whether the passkey may be synced between devices; fixed when it's made.</summary>
    public bool BackupEligible { get; set; }

    /// <summary>Whether it was synced, at its last use.</summary>
    public bool BackedUp { get; set; }

    /// <summary>How browsers reach the authenticator: <c>internal</c>, <c>hybrid</c>, <c>usb</c>…</summary>
    public List<string> Transports { get; set; } = [];

    /// <summary>What the authenticator said of itself when it was added: unverified, kept for a later rule on models.</summary>
    public byte[] AttestationObject { get; set; } = [];

    /// <summary>The user's own name for it. Shown to them only: never to administrators, in a log or an event.</summary>
    public string Name { get; set; } = string.Empty;

    public DateTimeOffset CreatedAt { get; set; }

    /// <summary>When it last signed the user in. A challenge made at or before then is refused, so an answer works once.</summary>
    public DateTimeOffset? LastUsedAt { get; set; }
}
