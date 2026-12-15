using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Identity's user store, answering a duplicate with Identity's error instead of an exception. The checks before an insert see only
/// the current tenant, and two requests can pass them at once. The database's unique keys decide: a user id is unique on the whole
/// server (an erased user's included), an email within its tenant.
/// </summary>
internal sealed class AuthServerUserStore(AuthServerDbContext context, IdentityErrorDescriber? describer = null)
    : UserOnlyStore<User, AuthServerDbContext, Guid, UserClaim, UserLogin, UserToken>(context, describer)
{
    public override async Task<IdentityResult> CreateAsync(User user, CancellationToken cancellationToken = default)
    {
        try
        {
            return await base.CreateAsync(user, cancellationToken);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } unique)
        {
            // Not inserted: stop tracking it, or the scope's next save would try again.
            Context.Entry(user).State = EntityState.Detached;

            // Codes only: Identity's descriptions of duplicates quote the email address.
            var code = unique.ConstraintName == "pk_users" ? UserAdminService.DuplicateIdErrorCode : DuplicateCode(unique.ConstraintName);
            if (code is null)
                throw;

            return IdentityResult.Failed(new IdentityError { Code = code, Description = "The user already exists." });
        }
    }

    public override async Task<IdentityResult> UpdateAsync(User user, CancellationToken cancellationToken = default)
    {
        try
        {
            return await base.UpdateAsync(user, cancellationToken);
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } unique
            && DuplicateCode(unique.ConstraintName) is { } code)
        {
            // Another request took the address after the checks. Not saved: back to the stored values, or the scope's next save would
            // try again.
            var entry = Context.Entry(user);
            entry.CurrentValues.SetValues(entry.OriginalValues);
            entry.State = EntityState.Unchanged;
            return IdentityResult.Failed(new IdentityError { Code = code, Description = "The user already exists." });
        }
    }

    private static string? DuplicateCode(string? constraintName) => constraintName switch
    {
        "ix_users_tenant_id_normalized_email" => nameof(IdentityErrorDescriber.DuplicateEmail),
        "ix_users_tenant_id_normalized_user_name" => nameof(IdentityErrorDescriber.DuplicateUserName),
        _ => null,
    };
}
