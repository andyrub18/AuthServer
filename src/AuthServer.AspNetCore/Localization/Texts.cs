using System.Globalization;
using System.Text.Encodings.Web;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.AspNetCore.Localization;

/// <summary>
/// Helpers for the user pages' texts (ADR-0016), which come from <see cref="Resources.PageTexts"/> in the request's culture. Core's messages
/// stay English: a page maps a failure's stable code to its own text.
/// </summary>
internal static class Texts
{
    /// <summary>A text with its <c>{0}</c>, <c>{1}</c>… filled in, in the request's culture.</summary>
    public static string Format(string text, params object?[] values) => string.Format(CultureInfo.CurrentCulture, text, values);

    /// <summary>A text whose <c>{0}</c> is <paramref name="value"/> in bold. Both are HTML-encoded.</summary>
    public static IHtmlContent WithStrong(string text, string? value)
    {
        var at = text.IndexOf("{0}", StringComparison.Ordinal);
        if (at < 0)
            return new HtmlString(HtmlEncoder.Default.Encode(text));

        return new HtmlContentBuilder()
            .Append(text[..at])
            .AppendHtml("<strong>")
            .Append(value ?? string.Empty)
            .AppendHtml("</strong>")
            .Append(text[(at + 3)..]);
    }

    /// <summary>
    /// What the password rules (ADR-0024) and Identity's checks of a new user say, by <see cref="IdentityError.Code"/>, with the
    /// tenant's shortest password. Identity's own describer stays as it is: a host app shares it.
    /// </summary>
    public static string Describe(IdentityError error, int passwordMinLength)
    {
        ArgumentNullException.ThrowIfNull(error);
        return error.Code switch
        {
            PasswordRules.TooShort => Format(Resources.PageTexts.Password_TooShort, passwordMinLength),
            PasswordRules.TooCommon => Resources.PageTexts.Password_TooCommon,
            PasswordRules.OwnWords => Resources.PageTexts.Password_OwnWords,
            nameof(IdentityErrorDescriber.PasswordMismatch) => Resources.PageTexts.Common_WrongCurrentPassword,
            nameof(IdentityErrorDescriber.DuplicateEmail) or nameof(IdentityErrorDescriber.DuplicateUserName) => Resources.PageTexts.Register_EmailTaken,
            nameof(IdentityErrorDescriber.InvalidEmail) or nameof(IdentityErrorDescriber.InvalidUserName) => Resources.PageTexts.Register_EmailInvalid,
            _ => Resources.PageTexts.Password_Rejected,
        };
    }

    /// <summary>
    /// The page's messages for a password the rules refuse, checked before a Core service is called with it, since Core's messages
    /// are English. None when the password passes.
    /// </summary>
    public static async Task<IReadOnlyList<string>> CheckPasswordAsync(
        UserManager<User> userManager, User user, string? password, int passwordMinLength)
    {
        ArgumentNullException.ThrowIfNull(userManager);
        if (string.IsNullOrEmpty(password))
            return [Resources.PageTexts.Validation_Required];

        var messages = new List<string>();
        foreach (var validator in userManager.PasswordValidators)
        {
            var result = await validator.ValidateAsync(userManager, user, password);
            messages.AddRange(result.Errors.Select(error => Describe(error, passwordMinLength)));
        }

        return [.. messages.Distinct(StringComparer.Ordinal)];
    }

    /// <summary>The page's text for a link that couldn't be used, by its failure's code.</summary>
    public static string LinkFailure(string? code) =>
        code == ActionTokenService.InvalidLinkError.Code ? Resources.PageTexts.Action_Invalid
        : code == ActionTokenService.EmailTaken.Code ? Resources.PageTexts.Action_EmailTaken
        : Resources.PageTexts.Action_Failed;
}
