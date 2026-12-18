using AuthServer.Core.ActionTokens;
using AuthServer.Core.Sessions;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.EntityFrameworkCore;

internal sealed class SessionStore(AuthServerDbContext db) : ISessionStore
{
    public async Task AddAsync(Session session, CancellationToken cancellationToken = default)
    {
        db.Sessions.Add(session);
        await db.SaveChangesAsync(cancellationToken);
        db.Entry(session).State = EntityState.Detached;
    }

    public async Task<(Session Session, string? UserStamp)?> FindWithStampAsync(Guid id, CancellationToken cancellationToken = default)
    {
        var found = await db.Sessions.AsNoTracking()
            .Where(session => session.Id == id)
            .Join(db.Users, session => session.UserId, user => user.Id, (session, user) => new { Session = session, user.SecurityStamp })
            .SingleOrDefaultAsync(cancellationToken);
        return found is null ? null : (found.Session, found.SecurityStamp);
    }

    public async Task<IReadOnlyList<Session>> ListActiveAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken = default) =>
        await db.Sessions.AsNoTracking()
            .Where(session => session.UserId == userId && session.ExpiresAt > now)
            .OrderByDescending(session => session.CreatedAt)
            .ToListAsync(cancellationToken);

    public async Task<IReadOnlyDictionary<Guid, int>> CountActiveAsync(
        IReadOnlyCollection<Guid> userIds, DateTimeOffset now, CancellationToken cancellationToken = default) =>
        await db.Sessions
            .Where(session => userIds.Contains(session.UserId) && session.ExpiresAt > now)
            .GroupBy(session => session.UserId)
            .Select(group => new { UserId = group.Key, Count = group.Count() })
            .ToDictionaryAsync(row => row.UserId, row => row.Count, cancellationToken);

    public Task TouchAsync(Guid id, DateTimeOffset lastSeenAt, DateTimeOffset expiresAt, CancellationToken cancellationToken = default) =>
        db.Sessions.Where(session => session.Id == id).ExecuteUpdateAsync(
            set => set.SetProperty(session => session.LastSeenAt, lastSeenAt).SetProperty(session => session.ExpiresAt, expiresAt),
            cancellationToken);

    public Task DeleteAsync(Guid id, CancellationToken cancellationToken = default) =>
        db.Sessions.Where(session => session.Id == id).ExecuteDeleteAsync(cancellationToken);

    public Task<int> DeleteForUserAsync(Guid userId, CancellationToken cancellationToken = default) =>
        db.Sessions.Where(session => session.UserId == userId).ExecuteDeleteAsync(cancellationToken);

    public Task<int> DeleteForUserExceptAsync(Guid userId, Guid keptId, CancellationToken cancellationToken = default) =>
        db.Sessions.Where(session => session.UserId == userId && session.Id != keptId).ExecuteDeleteAsync(cancellationToken);

    public Task DeleteExpiredForUserAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken = default) =>
        db.Sessions.Where(session => session.UserId == userId && session.ExpiresAt <= now).ExecuteDeleteAsync(cancellationToken);
}

internal sealed class ActionTokenStore(AuthServerDbContext db) : IActionTokenStore
{
    public async Task AddAsync(ActionToken token, CancellationToken cancellationToken = default)
    {
        db.ActionTokens.Add(token);
        await db.SaveChangesAsync(cancellationToken);
        db.Entry(token).State = EntityState.Detached;
    }

    public Task<ActionToken?> FindUsableAsync(byte[] tokenHash, DateTimeOffset now, CancellationToken cancellationToken = default) =>
        db.ActionTokens.AsNoTracking()
            .SingleOrDefaultAsync(token => token.TokenHash == tokenHash && token.UsedAt == null && token.ExpiresAt > now, cancellationToken);

    public async Task<DateTimeOffset?> LatestCreatedAtAsync(Guid userId, ActionPurpose purpose, CancellationToken cancellationToken = default) =>
        await db.ActionTokens.Where(token => token.UserId == userId && token.Purpose == purpose)
            .MaxAsync(token => (DateTimeOffset?)token.CreatedAt, cancellationToken);

    public Task DeleteUnusedAsync(byte[] tokenHash, CancellationToken cancellationToken = default) =>
        db.ActionTokens.Where(token => token.TokenHash == tokenHash && token.UsedAt == null).ExecuteDeleteAsync(cancellationToken);

    // The pending address goes with the use: a spent link keeps no personal data it no longer needs.
    public async Task<bool> MarkUsedAsync(Guid id, DateTimeOffset now, CancellationToken cancellationToken = default) =>
        await db.ActionTokens
            .Where(token => token.Id == id && token.UsedAt == null && token.ExpiresAt > now)
            .ExecuteUpdateAsync(set => set.SetProperty(token => token.UsedAt, now).SetProperty(token => token.NewEmail, (string?)null),
                cancellationToken) == 1;

    public Task DeleteUnusedAsync(Guid userId, ActionPurpose purpose, CancellationToken cancellationToken = default) =>
        db.ActionTokens.Where(token => token.UserId == userId && token.Purpose == purpose && token.UsedAt == null)
            .ExecuteDeleteAsync(cancellationToken);

    public Task DeleteSpentAsync(Guid userId, DateTimeOffset now, CancellationToken cancellationToken = default) =>
        db.ActionTokens.Where(token => token.UserId == userId && (token.UsedAt != null || token.ExpiresAt <= now))
            .ExecuteDeleteAsync(cancellationToken);
}
