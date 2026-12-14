using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Npgsql;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Identity's user store, answering a duplicate with Identity's error instead of an exception. The checks before an insert see only
/// the current tenant, and two requests can pass them at once. The database's unique keys decide: a user id is unique on the whole
/// server, an email within its tenant.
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
            var code = unique.ConstraintName switch
            {
                "pk_users" => UserAdminService.DuplicateIdErrorCode,
                "ix_users_tenant_id_normalized_email" => nameof(IdentityErrorDescriber.DuplicateEmail),
                "ix_users_tenant_id_normalized_user_name" => nameof(IdentityErrorDescriber.DuplicateUserName),
                _ => null,
            };
            if (code is null)
                throw;

            return IdentityResult.Failed(new IdentityError { Code = code, Description = "The user already exists." });
        }
    }
}
