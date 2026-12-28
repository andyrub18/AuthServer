using AuthServer.Core.Directories;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthServer.EntityFrameworkCore;

/// <summary>Users' links to the directories that provision them (ADR-0032). Its statements join the transaction of <see cref="UserLockStore"/>.</summary>
internal sealed class DirectoryStore(AuthServerDbContext db) : IDirectoryStore
{
    internal const string UserNameIndex = "ix_directory_links_tenant_id_normalized_user_name";

    public Task<DirectoryLink?> FindAsync(Guid userId, CancellationToken cancellationToken = default) =>
        db.DirectoryLinks.AsNoTracking().SingleOrDefaultAsync(link => link.UserId == userId, cancellationToken);

    // Two reads of one row each, by their indexes: a directory asks this of every user it holds.
    public async Task<Guid?> FindUserIdAsync(string normalizedUserName, CancellationToken cancellationToken = default) =>
        await db.DirectoryLinks.Where(link => link.NormalizedUserName == normalizedUserName)
            .Select(link => (Guid?)link.UserId)
            .SingleOrDefaultAsync(cancellationToken)
        ?? await db.Users.Where(user => user.NormalizedEmail == normalizedUserName && !db.DirectoryLinks.Any(link => link.UserId == user.Id))
            .Select(user => (Guid?)user.Id)
            .SingleOrDefaultAsync(cancellationToken);

    public async Task<DirectoryPage> SearchAsync(DirectoryQuery query, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(query);

        var users = db.Users.AsNoTracking();
        if (query.UserId is { } userId)
            users = users.Where(user => user.Id == userId);
        if (query.NormalizedEmail is { } email)
            users = users.Where(user => user.NormalizedEmail == email);
        if (query.ExternalId is var (clientId, externalId))
            users = users.Where(user =>
                db.DirectoryLinks.Any(link => link.UserId == user.Id && link.ClientId == clientId && link.ExternalId == externalId));

        var total = await users.CountAsync(cancellationToken);
        if (query.Take == 0 || query.Skip >= total)
            return new DirectoryPage([], total);

        // Ids are version 7, in time order: a user created meanwhile lands on the last page, and moves no one to another.
        var page = users.OrderBy(user => user.Id).Skip(query.Skip).Take(query.Take);
        var rows = await page
            .GroupJoin(db.DirectoryLinks, user => user.Id, link => link.UserId, (user, links) => new { user, links })
            .SelectMany(row => row.links.DefaultIfEmpty(), (row, link) => new { row.user, link })
            .OrderBy(row => row.user.Id)
            .ToListAsync(cancellationToken);
        return new DirectoryPage([.. rows.Select(row => new DirectoryUser(row.user, row.link))], total);
    }

    public void AddWithNextSave(DirectoryLink link) => db.DirectoryLinks.Add(link);

    public void Forget(DirectoryLink link) => db.Entry(link).State = EntityState.Detached;

    // A save inside a transaction is undone alone when it fails (EF Core sets a savepoint): the lock's transaction goes on.
    public async Task<bool> SaveAsync(DirectoryLink link, bool isNew, CancellationToken cancellationToken = default)
    {
        db.Entry(link).State = isNew ? EntityState.Added : EntityState.Modified;
        try
        {
            await db.SaveChangesAsync(cancellationToken);
            return true;
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException
        { SqlState: PostgresErrorCodes.UniqueViolation, ConstraintName: UserNameIndex })
        {
            return false;
        }
        finally
        {
            Forget(link);
        }
    }

    public async Task<bool> SetDisabledByDirectoryAsync(Guid userId, bool byDirectory, CancellationToken cancellationToken = default) =>
        await db.DirectoryLinks.Where(link => link.UserId == userId && link.DisabledByDirectory != byDirectory)
            .ExecuteUpdateAsync(set => set.SetProperty(link => link.DisabledByDirectory, byDirectory), cancellationToken) == 1;
}
