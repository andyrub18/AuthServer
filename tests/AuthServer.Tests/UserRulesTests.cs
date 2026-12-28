using AuthServer.AspNetCore.Areas.Auth.Pages.Account;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Users;

namespace AuthServer.Tests;

public sealed class UserRulesTests
{
    [Fact]
    public void A_user_without_a_password_is_invited() =>
        Assert.Equal(UserStatus.Invited, new User { PasswordHash = null }.Status);

    [Fact]
    public void A_user_with_a_password_is_active() =>
        Assert.Equal(UserStatus.Active, new User { PasswordHash = "hash" }.Status);

    [Theory]
    [InlineData(null)]
    [InlineData("hash")]
    public void A_disabled_user_is_disabled_whatever_their_password(string? passwordHash) =>
        Assert.Equal(UserStatus.Disabled, new User { PasswordHash = passwordHash, DisabledAt = DateTimeOffset.UnixEpoch }.Status);

    [Fact]
    public async Task A_password_for_an_unverified_address_is_refused_before_anything_is_looked_up()
    {
        // ADR-0020: nothing but the reader's rule should reach here; no service is needed to refuse it.
        var users = new UserAdminService(null!, null!, null!, null!, null!, null!, null!, null!, null!, null!, null!, null!);

        await Assert.ThrowsAsync<ArgumentException>(() => users.CreateWithPasswordAsync(
            new NewUser("ada@example.test", null, null), "Seed-Passw0rd", emailConfirmed: false, TestContext.Current.CancellationToken));
    }

    [Theory]
    [InlineData("fr")]
    [InlineData("ht")]
    [InlineData("en-US")]
    [InlineData("zh-Hant-TW")]
    public void Language_tags_are_accepted(string language) =>
        Assert.Empty(UserAdminService.Validate("a@example.test", null, null, language, null));

    [Theory]
    [InlineData("french")]
    [InlineData("f")]
    [InlineData("en_US")]
    [InlineData("en-")]
    public void Malformed_language_tags_are_refused(string language) =>
        Assert.Equal(
            ["The language must be a language tag such as 'fr', 'ht' or 'en-US'."],
            UserAdminService.Validate("a@example.test", null, null, language, null));

    [Theory]
    [InlineData("not-an-address")]
    [InlineData("@example.test")]
    [InlineData("user@")]
    [InlineData("a@b@example.test")]
    public void Malformed_email_addresses_are_refused(string email) =>
        Assert.Equal(["The email address is not valid."], UserAdminService.Validate(email, null, null, null, null));

    [Fact]
    public void A_user_needs_an_email_short_names_and_a_real_id()
    {
        var errors = UserAdminService.Validate("", new string('a', 101), null, null, Guid.Empty);

        Assert.Equal(["An email address is required.", "Names are at most 100 characters long.", "A given id can't be empty."], errors);
    }

    [Theory]
    [InlineData(ActionPurpose.EmailVerification, "verify_email")]
    [InlineData(ActionPurpose.Invitation, "set_password verify_email")]
    [InlineData(ActionPurpose.PasswordReset, "set_password")]
    public void Actions_name_their_purpose_in_any_order(ActionPurpose purpose, string actions) =>
        Assert.Equal(purpose, ActionTokenService.PurposeFor(actions.Split(' ')));

    [Theory]
    [InlineData("")]
    [InlineData("update_profile")]
    [InlineData("verify_email update_profile")]
    // An email change needs a pending address, which only the user gives (ADR-0014): administrators never send one.
    [InlineData("change_email")]
    public void Actions_no_purpose_performs_are_refused(string actions) =>
        Assert.Null(ActionTokenService.PurposeFor(actions.Split(' ', StringSplitOptions.RemoveEmptyEntries)));

    [Fact]
    public void An_invitation_confirms_the_email_before_setting_the_password() =>
        Assert.Equal([UserActions.VerifyEmail, UserActions.SetPassword], ActionTokenService.ActionsFor(ActionPurpose.Invitation));

    [Fact]
    public void An_email_change_link_changes_the_email() =>
        Assert.Equal([UserActions.ChangeEmail], ActionTokenService.ActionsFor(ActionPurpose.EmailChange));

    [Theory]
    [InlineData(true, true, ActionPurpose.PasswordReset)]
    [InlineData(true, false, ActionPurpose.Invitation)]
    [InlineData(false, false, ActionPurpose.Invitation)]
    public void Forgot_password_sends_a_reset_only_to_a_verified_address(bool hasPassword, bool emailConfirmed, ActionPurpose purpose)
    {
        var user = new User { PasswordHash = hasPassword ? "hash" : null, EmailConfirmed = emailConfirmed };

        Assert.Equal(purpose, ForgotPasswordModel.LinkFor(user));
    }
}
