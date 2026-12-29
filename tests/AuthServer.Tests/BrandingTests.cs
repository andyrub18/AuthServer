using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;

namespace AuthServer.Tests;

/// <summary>ADR-0016: only #RRGGBB reaches a style sheet, the text on the accent stays readable, and a logo's bytes match its type.</summary>
public sealed class BrandingTests
{
    [Theory]
    [InlineData("#2457c5", true)]
    [InlineData("#ABCDEF", true)]
    [InlineData("#12345", false)]
    [InlineData("#1234567", false)]
    [InlineData("2457c5", false)]
    [InlineData("#12345g", false)]
    [InlineData("red", false)]
    [InlineData("#123456\n", false)]
    [InlineData("#123456;}body{display:none", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Only_hash_and_six_hex_digits_are_an_accent_color(string? value, bool accepted) =>
        Assert.Equal(accepted, Branding.IsAccentColor(value));

    [Theory]
    [InlineData("#2457c5", "#ffffff")]
    [InlineData("#000000", "#ffffff")]
    [InlineData("#ffffff", "#000000")]
    [InlineData("#ffd400", "#000000")]
    [InlineData("#8a1c7c", "#ffffff")]
    public void The_text_on_the_accent_is_black_or_white_whichever_contrasts_more(string accent, string text) =>
        Assert.Equal(text, ColorContrast.TextOn(accent));

    [Fact]
    public void A_logo_s_type_comes_from_its_first_bytes()
    {
        Assert.Equal(Branding.Png, Branding.LogoTypeOf([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0, 0]));
        Assert.Equal(Branding.Jpeg, Branding.LogoTypeOf([0xFF, 0xD8, 0xFF, 0xE0]));
        Assert.Equal(Branding.WebP, Branding.LogoTypeOf("RIFF\0\0\0\0WEBPVP8 "u8));
        Assert.Null(Branding.LogoTypeOf("<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"u8));
        Assert.Null(Branding.LogoTypeOf("RIFF\0\0\0\0WAVE"u8));
        Assert.Null(Branding.LogoTypeOf([]));
    }

    [Theory]
    [InlineData("Acme Support", 0)]
    [InlineData("Acme\r\nBcc: someone", 1)]
    [InlineData("Acme\u0000", 1)]
    public void A_sender_name_holds_no_control_characters(string name, int errors) =>
        Assert.Equal(errors, Branding.ValidateSenderName(name).Count);

    [Fact]
    public void A_sender_name_has_at_most_64_characters()
    {
        Assert.Empty(Branding.ValidateSenderName(new string('a', 64)));
        Assert.Single(Branding.ValidateSenderName(new string('a', 65)));
    }
}
