using AuthServer.Core.Users;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Holds a user's row for the length of a transaction (ADR-0021, ADR-0022), as signing keys hold their tenant's. The scope's context is
/// Identity's too, so the saves of <see cref="Microsoft.AspNetCore.Identity.UserManager{TUser}"/> inside the work join the transaction.
/// </summary>
internal sealed class UserLockStore(AuthServerDbContext db) : IUserLockStore
{
    public Task<T> RunLockedAsync<T>(User user, Func<Task<T>> work, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(work);

        // Tried again whole when PostgreSQL refuses it for a conflict (ConflictRetryStrategy): each attempt reads the user again.
        return db.Database.CreateExecutionStrategy().ExecuteAsync(async cancellation =>
        {
            await using var transaction = await db.Database.BeginTransactionAsync(cancellation);

            // Requests for the same user queue here, and each reads the user once it holds the row.
            await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.users WHERE id = {user.Id} FOR UPDATE", cancellation);

            // What this scope read before, or an earlier attempt left unsaved, may be out of date: the user, their tokens and passkeys
            // as stored.
            foreach (var token in db.ChangeTracker.Entries<UserToken>().Where(token => token.Entity.UserId == user.Id).ToList())
                token.State = EntityState.Detached;
            foreach (var passkey in db.ChangeTracker.Entries<Passkey>().Where(passkey => passkey.Entity.UserId == user.Id).ToList())
                passkey.State = EntityState.Detached;
            await db.Entry(user).ReloadAsync(cancellation);

            var result = await work();
            await transaction.CommitAsync(cancellation);
            return result;
        }, cancellationToken);
    }
}
