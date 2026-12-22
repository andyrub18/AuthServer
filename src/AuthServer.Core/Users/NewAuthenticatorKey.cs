using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.Users;

/// <summary>
/// A key for an authenticator app that isn't stored yet (ADR-0021): setting one up stores it only once a code from it is
/// confirmed, so the old one keeps working until then. Identity's <see cref="AuthenticatorTokenProvider{TUser}"/> checks a code
/// against what <see cref="UserManager{TUser}.GetAuthenticatorKeyAsync"/> returns, its only call to the manager; this gives it a
/// manager whose store holds only the new key. No TOTP code of our own.
/// </summary>
internal static class NewAuthenticatorKey
{
    /// <summary>Whether <paramref name="code"/> is one Identity's provider accepts now for <paramref name="key"/>.</summary>
    public static async Task<bool> AcceptsAsync(User user, string key, string code)
    {
        ArgumentNullException.ThrowIfNull(user);
        ArgumentException.ThrowIfNullOrEmpty(key);

        // Nothing but the store is used: no hashing, validation, normalizing or token providers.
        using var keyOnly = new UserManager<User>(
            new KeyOnlyStore(key), Options.Create(new IdentityOptions()), passwordHasher: null!, [], [], keyNormalizer: null!,
            errors: null!, services: null!, NullLogger<UserManager<User>>.Instance);
        return await new AuthenticatorTokenProvider<User>().ValidateAsync(AuthenticatorService.Purpose, code, keyOnly, user);
    }

    /// <summary>Answers the key and nothing else: the provider asks for nothing else.</summary>
    private sealed class KeyOnlyStore(string key) : IUserAuthenticatorKeyStore<User>
    {
        public Task<string?> GetAuthenticatorKeyAsync(User user, CancellationToken cancellationToken) => Task.FromResult<string?>(key);

        public Task SetAuthenticatorKeyAsync(User user, string key, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<string> GetUserIdAsync(User user, CancellationToken cancellationToken) => Task.FromResult(user.Id.ToString());

        public Task<string?> GetUserNameAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task SetUserNameAsync(User user, string? userName, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<string?> GetNormalizedUserNameAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task SetNormalizedUserNameAsync(User user, string? normalizedName, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<IdentityResult> CreateAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<IdentityResult> UpdateAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<IdentityResult> DeleteAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<User?> FindByIdAsync(string userId, CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<User?> FindByNameAsync(string normalizedUserName, CancellationToken cancellationToken) => throw new NotSupportedException();

        public void Dispose()
        {
        }
    }
}
