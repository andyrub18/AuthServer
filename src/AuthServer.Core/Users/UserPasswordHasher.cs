using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;

namespace AuthServer.Core.Users;

/// <summary>
/// Identity's password hasher, given the text in NFC (ADR-0024): a password with an accent matches whichever way the device that types
/// it sends the accent. Text that has no NFC is hashed as typed: <see cref="PasswordRules"/> refuses it as a new password.
/// </summary>
public sealed class UserPasswordHasher : IPasswordHasher<User>
{
    private readonly IPasswordHasher<User> _hasher;

    public UserPasswordHasher(IOptions<PasswordHasherOptions>? options = null)
        : this(new PasswordHasher<User>(options))
    {
    }

    internal UserPasswordHasher(IPasswordHasher<User> hasher) => _hasher = hasher;

    public string HashPassword(User user, string password)
    {
        ArgumentNullException.ThrowIfNull(password);
        return _hasher.HashPassword(user, PasswordText.Normalize(password) ?? password);
    }

    /// <remarks>
    /// Text that NFC changes is also checked as typed: a password set before ADR-0024 was hashed that way, and keeps working on the
    /// device that set it. Both checks always run, a match or not: a locked account's password is checked for its time alone
    /// (ADR-0023), and stopping at a match would tell a right guess by its time.
    /// </remarks>
    public PasswordVerificationResult VerifyHashedPassword(User user, string hashedPassword, string providedPassword)
    {
        ArgumentNullException.ThrowIfNull(providedPassword);

        var text = PasswordText.Normalize(providedPassword) ?? providedPassword;
        var result = _hasher.VerifyHashedPassword(user, hashedPassword, text);
        if (string.Equals(text, providedPassword, StringComparison.Ordinal))
            return result;

        var asTyped = _hasher.VerifyHashedPassword(user, hashedPassword, providedPassword);
        return result is PasswordVerificationResult.Failed ? asTyped : result;
    }
}
