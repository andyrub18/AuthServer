using System.Security.Cryptography;
using AuthServer.Core.Users;
using Microsoft.EntityFrameworkCore;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Wipes an erased user's personal data in one transaction (ADR-0007). The query filters apply to these statements too: only the current
/// tenant's rows, and only a user not erased yet.
/// </summary>
internal sealed class UserErasureStore(AuthServerDbContext db) : IUserErasureStore
{
    public async Task<bool> EraseAsync(Guid userId, DateTimeOffset erasedAt, CancellationToken cancellationToken = default)
    {
        // Tried again whole when PostgreSQL refuses it for a conflict, which means nothing in it was committed (ConflictRetryStrategy).
        var wiped = await db.Database.CreateExecutionStrategy().ExecuteAsync(
            (userId, erasedAt), (_, state, cancellation) => WipeAsync(state.userId, state.erasedAt, cancellation), null, cancellationToken);

        // The statements bypassed the change tracker: forget the user's tracked copy, so no later save in this scope writes it back.
        foreach (var entry in db.ChangeTracker.Entries<User>().Where(entry => entry.Entity.Id == userId).ToList())
            entry.State = EntityState.Detached;

        return wiped == 1;
    }

    // Past the filter that hides erased users, by name: the tenant's filter still applies.
    public Task<bool> IsErasedAsync(Guid userId, CancellationToken cancellationToken = default) =>
        db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter])
            .AnyAsync(user => user.Id == userId && user.DeletedAt != null, cancellationToken);

    private async Task<int> WipeAsync(Guid userId, DateTimeOffset erasedAt, CancellationToken cancellationToken)
    {
        await using var transaction = await db.Database.BeginTransactionAsync(cancellationToken);

        // The user's row first, as UserLockStore takes it: a code check that holds it and saves the user's tokens would otherwise
        // wait for this transaction's tokens while this one waits for its row.
        await db.Database.ExecuteSqlAsync($"SELECT 1 FROM auth.users WHERE id = {userId} FOR UPDATE", cancellationToken);

        await db.UserClaims.Where(claim => claim.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.UserLogins.Where(login => login.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.UserTokens.Where(token => token.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.Passkeys.Where(passkey => passkey.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.ExternalLogins.Where(login => login.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.DirectoryLinks.Where(link => link.UserId == userId).ExecuteDeleteAsync(cancellationToken);
        await db.ActionTokens.Where(token => token.UserId == userId).ExecuteDeleteAsync(cancellationToken);

        // EndAllAsync deleted them; a password sign-in that landed since may have opened one.
        await db.Sessions.Where(session => session.UserId == userId).ExecuteDeleteAsync(cancellationToken);

        // New stamps, so nothing issued under the old ones could ever match again. The id, the tenant and the creation time stay.
        var securityStamp = Convert.ToHexString(RandomNumberGenerator.GetBytes(20));
        var concurrencyStamp = Guid.NewGuid().ToString();
        var wiped = await db.Users.Where(user => user.Id == userId).ExecuteUpdateAsync(set => set
            .SetProperty(user => user.Email, (string?)null)
            .SetProperty(user => user.NormalizedEmail, (string?)null)
            .SetProperty(user => user.EmailConfirmed, false)
            .SetProperty(user => user.UserName, (string?)null)
            .SetProperty(user => user.NormalizedUserName, (string?)null)
            .SetProperty(user => user.FirstName, string.Empty)
            .SetProperty(user => user.LastName, string.Empty)
            .SetProperty(user => user.PhoneNumber, (string?)null)
            .SetProperty(user => user.PhoneNumberConfirmed, false)
            .SetProperty(user => user.PasswordHash, (string?)null)
            .SetProperty(user => user.Language, (string?)null)
            .SetProperty(user => user.IsAdministrator, false)
            .SetProperty(user => user.LockoutEnd, (DateTimeOffset?)null)
            .SetProperty(user => user.AccessFailedCount, 0)
            .SetProperty(user => user.FailedPasswords, 0)
            .SetProperty(user => user.TwoFactorEnabled, false)
            .SetProperty(user => user.MfaRequired, false)
            .SetProperty(user => user.HasExternalLogin, false)
            .SetProperty(user => user.SecurityStamp, securityStamp)
            .SetProperty(user => user.ConcurrencyStamp, concurrencyStamp)
            .SetProperty(user => user.DeletedAt, erasedAt), cancellationToken);

        await transaction.CommitAsync(cancellationToken);
        return wiped;
    }
}
