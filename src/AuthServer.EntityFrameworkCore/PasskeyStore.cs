using AuthServer.Core.Users;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.EntityFrameworkCore;

/// <summary>Passkeys as AuthServer uses them (ADR-0026), next to Identity's own methods in <see cref="AuthServerUserStore"/>.</summary>
internal sealed class PasskeyStore(AuthServerDbContext db) : IPasskeyStore
{
    public async Task<IReadOnlyList<PasskeySummary>> ListAsync(Guid userId, CancellationToken cancellationToken = default) =>
        await db.Passkeys.Where(passkey => passkey.UserId == userId)
            .OrderBy(passkey => passkey.CreatedAt).ThenBy(passkey => passkey.Id)
            .Select(passkey => new PasskeySummary(passkey.Id, passkey.Name, passkey.CreatedAt, passkey.LastUsedAt))
            .ToListAsync(cancellationToken);

    public async Task<IReadOnlyDictionary<Guid, int>> CountAsync(
        IReadOnlyCollection<Guid> userIds, CancellationToken cancellationToken = default) =>
        await db.Passkeys.Where(passkey => userIds.Contains(passkey.UserId))
            .GroupBy(passkey => passkey.UserId)
            .Select(group => new { UserId = group.Key, Count = group.Count() })
            .ToDictionaryAsync(group => group.UserId, group => group.Count, cancellationToken);

    public Task<Passkey?> FindAsync(Guid userId, Guid passkeyId, CancellationToken cancellationToken = default) =>
        db.Passkeys.AsNoTracking().SingleOrDefaultAsync(passkey => passkey.UserId == userId && passkey.Id == passkeyId, cancellationToken);

    public Task<Guid?> FindIdAsync(Guid userId, byte[] credentialId, CancellationToken cancellationToken = default) =>
        db.Passkeys.Where(passkey => passkey.UserId == userId && passkey.CredentialId == credentialId)
            .Select(passkey => (Guid?)passkey.Id)
            .SingleOrDefaultAsync(cancellationToken);

    // One statement that checks and saves, so an answer can't be used twice whatever the caller holds.
    public async Task<bool> TryUseAsync(
        Guid passkeyId, DateTimeOffset challengeMadeAt, DateTimeOffset usedAt, long signCount, bool backedUp,
        CancellationToken cancellationToken = default) =>
        await db.Passkeys
            .Where(passkey => passkey.Id == passkeyId && (passkey.LastUsedAt == null || passkey.LastUsedAt < challengeMadeAt))
            .ExecuteUpdateAsync(set => set
                .SetProperty(passkey => passkey.LastUsedAt, usedAt)
                .SetProperty(passkey => passkey.SignCount, signCount)
                .SetProperty(passkey => passkey.BackedUp, backedUp), cancellationToken) == 1;

    public async Task<IReadOnlyList<Guid>> RemoveAllAsync(Guid userId, CancellationToken cancellationToken = default)
    {
        var ids = await db.Passkeys.Where(passkey => passkey.UserId == userId).Select(passkey => passkey.Id).ToListAsync(cancellationToken);
        if (ids.Count > 0)
            await db.Passkeys.Where(passkey => ids.Contains(passkey.Id)).ExecuteDeleteAsync(cancellationToken);
        return ids;
    }
}
