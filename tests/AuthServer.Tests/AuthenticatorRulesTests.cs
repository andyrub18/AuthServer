using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Users;

namespace AuthServer.Tests;

/// <summary>ADR-0021: what counts as a code from an authenticator app, how recovery codes are typed, and the answers asking again gives.</summary>
public sealed class AuthenticatorRulesTests
{
    [Theory]
    [InlineData("123456", "123456")]
    [InlineData(" 123 456 ", "123456")]
    public void Six_digits_are_a_code_from_the_authenticator(string typed, string digits)
    {
        Assert.True(AuthenticatorService.IsAuthenticatorCode(typed, out var read));
        Assert.Equal(digits, read);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("12345")]
    [InlineData("1234567")]
    [InlineData("12345a")]
    [InlineData("１２３４５６")]
    [InlineData("ABCDE-FGHIJ")]
    public void Anything_else_is_taken_for_a_recovery_code(string? typed) =>
        Assert.False(AuthenticatorService.IsAuthenticatorCode(typed, out _));

    [Theory]
    [InlineData("ABCDE-FGHIJ")]
    [InlineData("abcde fghij")]
    [InlineData(" AbCdE-fGhIj ")]
    public void Recovery_codes_ignore_case_spaces_and_the_hyphen(string typed) =>
        Assert.Equal("ABCDEFGHIJ", AuthenticatorService.NormalizeRecoveryCode(typed));

    [Fact]
    public void The_URI_names_the_tenant_and_the_account_escaped()
    {
        var uri = AuthenticatorService.UriFor("Acme & Co", "ada@example.test", "JBSWY3DPEHPK3PXP");

        Assert.Equal("otpauth://totp/Acme%20%26%20Co:ada%40example.test?secret=JBSWY3DPEHPK3PXP&issuer=Acme%20%26%20Co&digits=6&period=30", uri);
    }

    [Fact]
    public void With_an_authenticator_a_wrong_password_and_a_wrong_code_get_one_answer()
    {
        var wrongPassword = new Reauthentication(ReauthenticationOutcome.WrongPassword, WithCode: true).Message;
        var wrongCode = new Reauthentication(ReauthenticationOutcome.WrongCode, WithCode: true).Message;

        Assert.Equal(wrongPassword, wrongCode);
        Assert.NotEqual(wrongPassword, new Reauthentication(ReauthenticationOutcome.WrongPassword, WithCode: false).Message);
    }

    [Fact]
    public void The_shown_key_is_grouped_by_four_and_its_QR_code_is_an_SVG_image()
    {
        var view = AuthenticatorKeyView.For("Acme", "ada@example.test", "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP");

        Assert.Equal("JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP", view.GroupedKey);
        Assert.StartsWith("data:image/svg+xml;base64,", view.QrCodeDataUri);
    }
}
