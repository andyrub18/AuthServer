using System.Security.Cryptography;
using AuthServer.Core.Directories;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Identity's user store, answering a duplicate with Identity's error instead of an exception. The checks before an insert see only
/// the current tenant, and two requests can pass them at once. The database's unique keys decide: a user id is unique on the whole
/// server (an erased user's included), an email within its tenant.
/// </summary>
/// <remarks>
/// A second factor's secrets never reach <c>user_tokens</c> as they are (ADR-0021): the authenticator key and AuthServer's own
/// tokens (<see cref="AuthenticatorService.LoginProvider"/>) are protected with Data Protection under a purpose that names the
/// tenant and the user, as the tenants' signing keys are (ADR-0001), and recovery codes are hashed with Identity's password hasher,
/// so they still work if the key ring is lost.
/// Identity's passkey methods work on AuthServer's own <see cref="Passkey"/> (ADR-0026): its entity isn't in the model.
/// </remarks>
internal sealed partial class AuthServerUserStore(
    AuthServerDbContext context,
    IDataProtectionProvider dataProtection,
    IPasswordHasher<User> passwordHasher,
    ILogger<AuthServerUserStore> logger,
    IdentityErrorDescriber? describer = null)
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
            var result = await base.UpdateAsync(user, cancellationToken);

            // Another request saved the user first: back to what was loaded, or the scope's next save (an audit event) would fail too.
            if (result.Errors.Any(error => error.Code == nameof(IdentityErrorDescriber.ConcurrencyFailure)))
                Revert(user);
            return result;
        }
        catch (DbUpdateException exception) when (exception.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation } unique
            && DuplicateCode(unique.ConstraintName) is { } code)
        {
            // Another request took the address, or added the passkey, after the checks. Not saved: back to the stored values, or the
            // scope's next save would try again.
            Revert(user);
            return IdentityResult.Failed(new IdentityError { Code = code, Description = "It already exists." });
        }
    }

    public override async Task<string?> GetAuthenticatorKeyAsync(User user, CancellationToken cancellationToken)
    {
        var stored = await base.GetAuthenticatorKeyAsync(user, cancellationToken);
        if (stored is null)
            return null;

        try
        {
            return KeyProtector(user).Unprotect(stored);
        }
        catch (CryptographicException exception)
        {
            // The key ring that protected it is gone. Its codes can't be checked any more: recovery codes still work.
            LogUnreadableKey(logger, exception.GetType().Name, user.Id);
            return null;
        }
    }

    public override Task SetAuthenticatorKeyAsync(User user, string key, CancellationToken cancellationToken) =>
        base.SetAuthenticatorKeyAsync(user, KeyProtector(user).Protect(key), cancellationToken);

    public override async Task<string?> GetTokenAsync(User user, string loginProvider, string name, CancellationToken cancellationToken)
    {
        var stored = await base.GetTokenAsync(user, loginProvider, name, cancellationToken);
        if (stored is null || loginProvider != AuthenticatorService.LoginProvider)
            return stored;

        try
        {
            return TokenProtector(user, name).Unprotect(stored);
        }
        catch (CryptographicException exception)
        {
            LogUnreadableToken(logger, exception.GetType().Name, user.Id);
            return null;
        }
    }

    public override Task SetTokenAsync(User user, string loginProvider, string name, string? value, CancellationToken cancellationToken) =>
        base.SetTokenAsync(
            user, loginProvider, name,
            value is not null && loginProvider == AuthenticatorService.LoginProvider ? TokenProtector(user, name).Protect(value) : value,
            cancellationToken);

    /// <summary>Keeps a hash of each code, as Identity keeps a password's. Identity would keep the codes themselves.</summary>
    public override Task ReplaceCodesAsync(User user, IEnumerable<string> recoveryCodes, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(recoveryCodes);
        var hashes = recoveryCodes.Select(code => passwordHasher.HashPassword(user, AuthenticatorService.NormalizeRecoveryCode(code)));
        return base.SetTokenAsync(user, AuthenticatorService.IdentityLoginProvider, AuthenticatorService.RecoveryCodesTokenName,
            string.Join(';', hashes), cancellationToken);
    }

    /// <summary>Spends the code whose hash matches, if one does. The caller's save then checks the user's concurrency stamp.</summary>
    public override async Task<bool> RedeemCodeAsync(User user, string code, CancellationToken cancellationToken)
    {
        var normalized = AuthenticatorService.NormalizeRecoveryCode(code);
        var hashes = await StoredCodesAsync(user, cancellationToken);
        var match = normalized.Length == 0
            ? null
            : hashes.FirstOrDefault(hash => passwordHasher.VerifyHashedPassword(user, hash, normalized) != PasswordVerificationResult.Failed);
        if (match is null)
            return false;

        await base.SetTokenAsync(user, AuthenticatorService.IdentityLoginProvider, AuthenticatorService.RecoveryCodesTokenName,
            string.Join(';', hashes.Where(hash => hash != match)), cancellationToken);
        return true;
    }

    public override async Task<int> CountCodesAsync(User user, CancellationToken cancellationToken) =>
        (await StoredCodesAsync(user, cancellationToken)).Count;

    private async Task<List<string>> StoredCodesAsync(User user, CancellationToken cancellationToken) =>
        [.. ((await base.GetTokenAsync(user, AuthenticatorService.IdentityLoginProvider, AuthenticatorService.RecoveryCodesTokenName,
            cancellationToken)) ?? string.Empty).Split(';', StringSplitOptions.RemoveEmptyEntries)];

    /// <summary>Adds the user's passkey, or saves what changed in it. The caller's save writes it.</summary>
    public override async Task AddOrUpdatePasskeyAsync(User user, UserPasskeyInfo passkey, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentNullException.ThrowIfNull(passkey);

        var row = await RowAsync(user, passkey.CredentialId, cancellationToken);
        if (row is null)
        {
            row = new Passkey
            {
                UserId = user.Id,
                CredentialId = passkey.CredentialId,
                PublicKey = passkey.PublicKey,
                BackupEligible = passkey.IsBackupEligible,
                Transports = [.. passkey.Transports ?? []],
                AttestationObject = passkey.AttestationObject,
                CreatedAt = passkey.CreatedAt,
            };
            Context.Passkeys.Add(row);
        }

        row.Name = passkey.Name ?? string.Empty;
        row.SignCount = passkey.SignCount;
        row.BackedUp = passkey.IsBackedUp;
    }

    public override async Task<IList<UserPasskeyInfo>> GetPasskeysAsync(User user, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        var rows = await Context.Passkeys.AsNoTracking().Where(passkey => passkey.UserId == user.Id).ToListAsync(cancellationToken);
        return [.. rows.Select(ToInfo)];
    }

    public override async Task<User?> FindByPasskeyIdAsync(byte[] credentialId, CancellationToken cancellationToken) =>
        await Context.Passkeys.Where(passkey => passkey.CredentialId == credentialId).Select(passkey => (Guid?)passkey.UserId)
            .SingleOrDefaultAsync(cancellationToken) is { } userId
            ? await FindUserAsync(userId, cancellationToken)
            : null;

    public override async Task<UserPasskeyInfo?> FindPasskeyAsync(User user, byte[] credentialId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        return await Context.Passkeys.AsNoTracking()
            .SingleOrDefaultAsync(passkey => passkey.UserId == user.Id && passkey.CredentialId == credentialId, cancellationToken) is { } row
            ? ToInfo(row)
            : null;
    }

    public override async Task RemovePasskeyAsync(User user, byte[] credentialId, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(user);
        if (await RowAsync(user, credentialId, cancellationToken) is { } row)
            Context.Passkeys.Remove(row);
    }

    private Task<Passkey?> RowAsync(User user, byte[] credentialId, CancellationToken cancellationToken) =>
        Context.Passkeys.SingleOrDefaultAsync(passkey => passkey.UserId == user.Id && passkey.CredentialId == credentialId, cancellationToken);

    // Only passkeys that the person unlocked are stored (userVerification: required). The browser's own words when it was made aren't
    // kept: they'd only serve to check an attestation again, and none is asked.
    private static UserPasskeyInfo ToInfo(Passkey row) => new(
        row.CredentialId, row.PublicKey, row.CreatedAt, checked((uint)row.SignCount), [.. row.Transports], isUserVerified: true,
        row.BackupEligible, row.BackedUp, row.AttestationObject, clientDataJson: [])
    {
        Name = row.Name,
    };

    // A value copied to another user's row, or another tenant's, can't be read there.
    private IDataProtector KeyProtector(User user) =>
        dataProtection.CreateProtector("AuthServer.Authenticator.Key", user.TenantId.ToString(), user.Id.ToString());

    private IDataProtector TokenProtector(User user, string name) =>
        dataProtection.CreateProtector("AuthServer.UserToken", user.TenantId.ToString(), user.Id.ToString(), name);

    // The user back to the values it was loaded with, and its tokens' unsaved changes undone, with a passkey that wasn't stored.
    private void Revert(User user)
    {
        var entry = Context.Entry(user);
        entry.CurrentValues.SetValues(entry.OriginalValues);
        entry.State = EntityState.Unchanged;

        foreach (var token in Context.ChangeTracker.Entries<UserToken>().Where(token => token.Entity.UserId == user.Id).ToList())
        {
            if (token.State == EntityState.Added)
            {
                token.State = EntityState.Detached;
            }
            else if (token.State is EntityState.Modified or EntityState.Deleted)
            {
                token.CurrentValues.SetValues(token.OriginalValues);
                token.State = EntityState.Unchanged;
            }
        }

        foreach (var passkey in Context.ChangeTracker.Entries<Passkey>()
            .Where(passkey => passkey.Entity.UserId == user.Id && passkey.State == EntityState.Added).ToList())
            passkey.State = EntityState.Detached;
    }

    private static string? DuplicateCode(string? constraintName) => constraintName switch
    {
        "ix_users_tenant_id_normalized_email" => nameof(IdentityErrorDescriber.DuplicateEmail),
        "ix_users_tenant_id_normalized_user_name" => nameof(IdentityErrorDescriber.DuplicateUserName),
        "ix_user_passkeys_tenant_id_credential_id" => PasskeyService.DuplicateErrorCode,
        // Saved with a user that a directory creates (ADR-0032).
        DirectoryStore.UserNameIndex => DirectoryService.DuplicateUserNameErrorCode,
        _ => null,
    };

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "User {UserId}'s authenticator key couldn't be read ({ExceptionType}): the Data Protection key ring may have changed.")]
    private static partial void LogUnreadableKey(ILogger logger, string exceptionType, Guid userId);

    [LoggerMessage(Level = LogLevel.Warning,
        Message = "One of user {UserId}'s own tokens couldn't be read ({ExceptionType}): the Data Protection key ring may have changed.")]
    private static partial void LogUnreadableToken(ILogger logger, string exceptionType, Guid userId);
}
