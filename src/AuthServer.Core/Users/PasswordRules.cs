using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Core.Users;

/// <summary>
/// What a new password must be (ADR-0024), wherever it is set: at least as long as the current tenant asks, not on the list of common
/// ones, and not made of the user's or the tenant's own words. No character types, no expiry, no history. Existing passwords are never
/// checked: they work until they are changed.
/// </summary>
/// <remarks>
/// Identity runs every registered <see cref="IPasswordValidator{TUser}"/>: an embedding app adds a check of its own by registering
/// another one for <see cref="User"/>. Identity's own <c>PasswordOptions</c> are a host app's, and change nothing here.
/// </remarks>
public sealed class PasswordRules(ITenantContext tenantContext) : IPasswordValidator<User>
{
    /// <summary>The shortest password of a tenant that never chose a length.</summary>
    public const int DefaultMinLength = 15;

    /// <summary>A tenant asks for a length between this one and <see cref="HighestMinLength"/>.</summary>
    public const int LowestMinLength = 8;

    public const int HighestMinLength = 64;

    /// <summary>After this many wrong passwords in a row, the password is blocked until a link sets a new one.</summary>
    public const int MaxFailures = 100;

    /// <summary>The errors' codes. They start with <c>Password</c>, as Identity's do.</summary>
    public const string TooShort = nameof(IdentityErrorDescriber.PasswordTooShort);
    public const string OnlySpaces = "PasswordOnlySpaces";
    public const string NotText = "PasswordNotText";
    public const string TooCommon = "PasswordTooCommon";
    public const string OwnWords = "PasswordOwnWords";

    // A shorter word is too common in good passwords to mean anything.
    private const int ShortestWord = 4;

    public Task<IdentityResult> ValidateAsync(UserManager<User> manager, User user, string? password)
    {
        ArgumentNullException.ThrowIfNull(user);

        var errors = Check(password, user, tenantContext.Current);
        return Task.FromResult(errors.Count == 0 ? IdentityResult.Success : IdentityResult.Failed([.. errors]));
    }

    /// <summary>Everything wrong with <paramref name="password"/>; none when it may be used.</summary>
    internal static IReadOnlyList<IdentityError> Check(string? password, User user, CurrentTenant? tenant)
    {
        if (PasswordText.Normalize(password ?? string.Empty) is not { } text)
            return [Error(NotText, "The password holds characters that aren't text, or too many accents on one letter.")];
        if (text.Length > 0 && string.IsNullOrWhiteSpace(text))
            return [Error(OnlySpaces, "A password can't be only spaces.")];

        var errors = new List<IdentityError>();
        var minLength = tenant?.PasswordMinLength ?? DefaultMinLength;
        if (PasswordText.Length(text) < minLength)
            errors.Add(Error(TooShort, $"Use at least {minLength} characters."));

        // As typed, then without what people add around a word to get past a rule: "Password1234567!" is "password".
        var typed = text.ToLowerInvariant();
        var word = PasswordText.WithoutEnds(typed);
        if (CommonPasswords.Contains(typed) || CommonPasswords.Contains(word))
            errors.Add(Error(TooCommon, "This password is too common, or a common word with digits or symbols around it."));
        if (IsOwnWord(typed, user, tenant))
            errors.Add(Error(OwnWords, "The user's name, their email address or the organization's name isn't a password."));
        return errors;
    }

    private static bool IsOwnWord(string typed, User user, CurrentTenant? tenant)
    {
        string?[] own =
        [
            user.Email, user.Email?.Split('@')[0],
            user.FirstName, user.LastName, user.FirstName + user.LastName, user.LastName + user.FirstName,
            tenant?.DisplayName, tenant?.Slug,
        ];

        var password = PasswordText.WithoutSeparators(typed);
        var letters = PasswordText.WithoutEnds(password);
        return own.OfType<string>()
            .Select(text => PasswordText.WithoutSeparators((PasswordText.Normalize(text) ?? text).ToLowerInvariant()))
            .Where(text => PasswordText.Length(text) >= ShortestWord)
            .Any(text => text == password || IsPadded(text));

        // The word with nothing but digits around it. It may have digits of its own at its ends: "acme360123456" is "acme360".
        bool IsPadded(string text) =>
            letters.Length > 0 && letters == PasswordText.WithoutEnds(text) && password.Contains(text, StringComparison.Ordinal);
    }

    private static IdentityError Error(string code, string description) => new() { Code = code, Description = description };
}
