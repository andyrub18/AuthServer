using AuthServer.Core.Users;
using AuthServer.Testing;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Tests;

// ADR-0021's spike: Identity's own provider checks a code against a key that isn't stored yet.
public sealed class NewAuthenticatorKeyTests
{
    private static readonly User User = new() { TenantId = Guid.NewGuid() };

    private static string NewKey()
    {
        using var users = new UserManager<User>(new NoStore(), null!, null!, [], [], null!, null!, null!, null!);
        return users.GenerateNewAuthenticatorKey();
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(1)]
    public async Task A_code_from_the_new_key_is_accepted(int stepOffset)
    {
        var key = NewKey();

        Assert.True(await NewAuthenticatorKey.AcceptsAsync(User, key, Totp.Code(key, stepOffset)));
    }

    [Fact]
    public async Task A_wrong_code_or_one_from_another_key_is_refused()
    {
        var key = NewKey();

        Assert.False(await NewAuthenticatorKey.AcceptsAsync(User, key, Totp.WrongCode(key)));
        Assert.False(await NewAuthenticatorKey.AcceptsAsync(User, key, Totp.Code(NewKey())));
        Assert.False(await NewAuthenticatorKey.AcceptsAsync(User, key, "not a code"));
    }

    private sealed class NoStore : IUserStore<User>
    {
        public Task<string> GetUserIdAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<string?> GetUserNameAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task SetUserNameAsync(User user, string? userName, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<string?> GetNormalizedUserNameAsync(User user, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task SetNormalizedUserNameAsync(User user, string? normalizedName, CancellationToken cancellationToken) => throw new NotSupportedException();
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
