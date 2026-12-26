using System.Diagnostics;
using System.Text;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Tests;

/// <summary>ADR-0024: what a new password must be, the list of common ones, and the text that is hashed.</summary>
public sealed class PasswordRulesTests
{
    [Theory]
    [InlineData("a quiet lamp by the river")]
    [InlineData("correct horse battery staple")]
    // A common word, or one of the user's own, inside a longer phrase.
    [InlineData("my password is a secret song")]
    [InlineData("ada walks to acme travel at noon")]
    // Nothing asks for letters.
    [InlineData("8274 6501 9384 7561")]
    [InlineData("ti kreyòl la ap chante")]
    public void A_long_password_passes_whatever_its_characters(string password) => Assert.Empty(Codes(password));

    [Theory]
    [InlineData("", "PasswordTooShort")]
    [InlineData(null, "PasswordTooShort")]
    [InlineData("lamp by a river", null)]
    [InlineData("lamp by river!", "PasswordTooShort")]
    public void A_password_has_15_characters_at_least(string? password, string? refused) =>
        Assert.Equal(refused is null ? [] : [refused], Codes(password));

    [Theory]
    [InlineData(8, "lamp 🌊 x", null)]
    [InlineData(9, "lamp 🌊 x", "PasswordTooShort")]
    [InlineData(64, "a quiet lamp by the river", "PasswordTooShort")]
    public void The_tenant_sets_the_length(int minLength, string password, string? refused) =>
        Assert.Equal(refused is null ? [] : [refused], Codes(password, minLength));

    [Fact]
    public void An_emoji_counts_as_one_character()
    {
        // 14 and 15 of them: 28 and 30 of .NET's characters.
        Assert.Equal([PasswordRules.TooShort], Codes(string.Concat(Enumerable.Repeat("🌊", 14))));
        Assert.Empty(Codes(string.Concat(Enumerable.Repeat("🌊", 15))));
    }

    [Fact]
    public void An_accent_typed_as_a_character_of_its_own_doesn_t_make_a_password_longer()
    {
        // 14 letters, one of them accented, in 15 code points.
        var decomposed = "chante kreyòl ".Trim().Normalize(NormalizationForm.FormD) + "e";

        Assert.Equal(15, PasswordText.Length(decomposed));
        Assert.Equal([PasswordRules.TooShort], Codes(decomposed));
    }

    [Theory]
    [InlineData("                    ")]
    [InlineData("\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0\u00a0")]
    public void Only_spaces_is_refused(string password) => Assert.Equal([PasswordRules.OnlySpaces], Codes(password));

    [Fact]
    public void What_isn_t_unicode_text_is_refused()
    {
        Assert.Equal([PasswordRules.NotText], Codes("a quiet lamp by the river" + '\ud800'));
        Assert.Equal([PasswordRules.NotText], Codes("a quiet lamp by the river" + '\ufffe'));
    }

    [Theory]
    [InlineData(30, null)]
    [InlineData(31, "PasswordNotText")]
    public void No_letter_has_more_than_30_marks(int marks, string? refused) =>
        Assert.Equal(refused is null ? [] : [refused], Codes("a quiet lamp by the river" + new string('\u0301', marks)));

    [Fact]
    public void Every_character_that_NFC_sorts_counts_as_a_mark()
    {
        // Sorting is what takes the square of a run's length. U+0316 goes before U+0301, unless what stands between them ends the run.
        var missed = new List<string>();
        for (var code = 0; code <= 0x10FFFF; code++)
        {
            // U+FFFE isn't text.
            if (!Rune.IsValid(code) || code == 0xFFFE)
                continue;

            var character = new Rune(code).ToString();
            var sorted = $"\u0301{character}\u0316".Normalize(NormalizationForm.FormD);
            if (sorted.IndexOf('\u0316', StringComparison.Ordinal) < sorted.IndexOf('\u0301', StringComparison.Ordinal)
                && PasswordText.Normalize("a" + string.Concat(Enumerable.Repeat(character, PasswordText.MostMarks + 1))) is not null)
                missed.Add($"U+{code:X4}");
        }

        Assert.Empty(missed);
    }

    [Fact]
    public void A_password_of_marks_alone_is_hashed_and_checked_as_fast_as_another()
    {
        // The sign-in page takes any text from anyone. In NFC this one took 30 seconds each time (ADR-0024's security review).
        var typed = "a" + new string('\u0301', 100_000) + new string('\u0316', 100_000);
        var hasher = new UserPasswordHasher();
        var watch = Stopwatch.StartNew();

        var hash = hasher.HashPassword(new User(), typed);
        var result = hasher.VerifyHashedPassword(new User(), hash, typed);

        Assert.Equal(PasswordVerificationResult.Success, result);
        Assert.Equal([PasswordRules.NotText], Codes(typed));
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(10), $"{watch.Elapsed}");
    }

    [Theory]
    [InlineData("1234567890123456")]
    [InlineData("qwertyuiopasdfgh")]
    // A common word doesn't hide behind digits, symbols and spaces, nor behind capitals.
    [InlineData("Password1234567!")]
    [InlineData("  PASSWORD 2026  ")]
    [InlineData("!!!Sunshine!!!!!!")]
    // Nor does one too short to be a password itself (ADR-0025).
    [InlineData("Dragon123456789!")]
    [InlineData("qwerty!!!!!!!!!!")]
    [InlineData("2026 Love 2026 2026")]
    public void Common_passwords_are_refused(string password) => Assert.Equal([PasswordRules.TooCommon], Codes(password));

    [Fact]
    public void A_short_word_with_digits_around_it_is_refused_whatever_the_tenant_s_length() =>
        Assert.Equal([PasswordRules.TooCommon], Codes("Qwerty2026!", minLength: 8));

    [Theory]
    // Short common words, together with others.
    [InlineData("love my dragon")]
    [InlineData("dragon river table")]
    // Words of 3 letters are too common in good passwords to mean anything.
    [InlineData("abc 8274 6501")]
    public void A_short_common_word_that_isn_t_alone_passes(string password) => Assert.Empty(Codes(password, minLength: 8));

    [Fact]
    public void Every_reason_is_given_at_once() =>
        Assert.Equal([PasswordRules.TooShort, PasswordRules.TooCommon], Codes("Password1"));

    [Theory]
    [InlineData("ada.lovelace.1815@example.test")]
    [InlineData("Ada.Lovelace.1815@Example.Test")]
    [InlineData("ada.lovelace.1815")]
    [InlineData("Ada Lovelace 1815")]
    [InlineData("lovelace ada!!!!")]
    // The tenant's name and slug, however they are separated.
    [InlineData("AcmeTravel2026!")]
    [InlineData("acme-travel-2026")]
    [InlineData("ACME travel     ")]
    [InlineData("acme-hq-01-01-01")]
    public void The_user_s_and_the_tenant_s_own_words_are_refused(string password) =>
        Assert.Equal([PasswordRules.OwnWords], Codes(password));

    [Theory]
    [InlineData("Acme 360", "acme360123456789", true)]
    [InlineData("Acme 360", "2026 Acme-360 !!!!", true)]
    [InlineData("3 Kalalou", "123 3-kalalou 456", true)]
    // Digits alone are only what they are: any longer number may hold them.
    [InlineData("20262027", "2026-2027-------", true)]
    [InlineData("20262027", "1111202620271111", false)]
    // Another number than the tenant's, and its name inside a longer phrase.
    [InlineData("Acme 360", "acme 8274 6501 93", false)]
    [InlineData("Acme 360", "acme360 by the river", false)]
    public void An_own_word_with_digits_of_its_own_is_found_too(string tenant, string password, bool refused) =>
        Assert.Equal(refused ? [PasswordRules.OwnWords] : [], Codes(password, tenant: tenant));

    [Fact]
    public void An_address_that_ends_with_digits_is_found_too() =>
        Assert.Equal([PasswordRules.OwnWords], Codes("jdupont7500000000", user: new User { Email = "jdupont75@example.test" }));

    [Fact]
    public void A_name_that_many_people_use_as_a_password_gets_both_reasons() =>
        Assert.Equal([PasswordRules.TooCommon, PasswordRules.OwnWords], Codes("Lovelace 1815-1852"));

    [Fact]
    public void An_accented_name_is_found_however_the_accent_is_typed()
    {
        var user = new User { Email = "j@example.test", FirstName = "Wideline", LastName = "Bélizaire" };

        foreach (var form in new[] { NormalizationForm.FormC, NormalizationForm.FormD })
            Assert.Equal([PasswordRules.OwnWords], Codes("wideline bélizaire".Normalize(form), user: user));
    }

    [Fact]
    public void Words_of_fewer_than_4_characters_aren_t_used()
    {
        // "Ada" alone, and an address that says nothing.
        var user = new User { Email = "ada@example.test", FirstName = "Ada" };

        Assert.Empty(Codes("ada 1815 1815 1815", user: user));
    }

    [Fact]
    public void Another_user_s_words_say_nothing() =>
        Assert.Empty(Codes("Ada Lovelace 1815", user: new User { Email = "grace@example.test", FirstName = "Grace", LastName = "Hopper" }));

    [Theory]
    [InlineData("Password1234567!", "Password")]
    [InlineData("12 mots de passe 34", "mots de passe")]
    [InlineData("été2026", "été")]
    // A vowel sign belongs to its letter; an emoji's variation selector to nothing that's kept.
    [InlineData("123नमस्ते123", "नमस्ते")]
    [InlineData("soleil❤️", "soleil")]
    [InlineData("1234!", "")]
    [InlineData("", "")]
    public void The_ends_go_and_the_middle_stays(string text, string expected) => Assert.Equal(expected, PasswordText.WithoutEnds(text));

    [Fact]
    public void The_list_is_whole_and_written_as_it_is_compared()
    {
        Assert.Equal(227_536, CommonPasswords.All.Count);
        Assert.All(CommonPasswords.All, password =>
        {
            Assert.Equal((PasswordText.Normalize(password) ?? password).ToLowerInvariant(), password);
            // A shorter entry is only ever compared with what is left of a password: the script that builds the list takes the same.
            if (PasswordText.Length(password) is var length && length < PasswordRules.LowestMinLength)
                Assert.Equal((true, password), (length >= 4, PasswordText.WithoutEnds(password)));
        });
    }

    [Theory]
    [InlineData(NormalizationForm.FormC, NormalizationForm.FormD)]
    [InlineData(NormalizationForm.FormD, NormalizationForm.FormC)]
    public void An_accent_matches_whichever_way_it_is_typed(NormalizationForm set, NormalizationForm typed)
    {
        var hasher = new UserPasswordHasher();
        var hash = hasher.HashPassword(new User(), "ti kreyòl la ap chante".Normalize(set));

        Assert.Equal(PasswordVerificationResult.Success,
            hasher.VerifyHashedPassword(new User(), hash, "ti kreyòl la ap chante".Normalize(typed)));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyHashedPassword(new User(), hash, "ti kreyol la ap chante"));
    }

    [Fact]
    public void A_password_set_before_the_text_was_normalized_keeps_working()
    {
        // Identity's own hasher hashed what the device sent: here, letters followed by their accents.
        var typed = "Kreyòl2026".Normalize(NormalizationForm.FormD);
        var hash = new PasswordHasher<User>().HashPassword(new User(), typed);
        var hasher = new UserPasswordHasher();

        Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyHashedPassword(new User(), hash, typed));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyHashedPassword(new User(), hash, "Kreyol2026"));
    }

    [Theory]
    [InlineData(NormalizationForm.FormC, 1)]
    [InlineData(NormalizationForm.FormD, 2)]
    public void The_number_of_checks_depends_on_the_text_never_on_the_answer(NormalizationForm form, int checks)
    {
        // A locked account's password is checked for its time alone: one check fewer for the right password would give it away.
        var right = "ti kreyòl la ap chante".Normalize(form);
        var hash = new UserPasswordHasher().HashPassword(new User(), right);

        foreach (var typed in new[] { right, "yon lòt kreyòl".Normalize(form) })
        {
            var counting = new CountingHasher();
            new UserPasswordHasher(counting).VerifyHashedPassword(new User(), hash, typed);
            Assert.Equal(checks, counting.Checks);
        }
    }

    [Fact]
    public void Text_that_can_t_be_normalized_is_checked_as_typed()
    {
        var hasher = new UserPasswordHasher();
        const string typed = "a quiet lamp\ufffe";

        var hash = hasher.HashPassword(new User(), typed);

        Assert.Equal(PasswordVerificationResult.Success, hasher.VerifyHashedPassword(new User(), hash, typed));
        Assert.Equal(PasswordVerificationResult.Failed, hasher.VerifyHashedPassword(new User(), hash, "a quiet lamp"));
    }

    [Theory]
    [InlineData(99, false)]
    [InlineData(100, true)]
    public void A_password_is_blocked_at_the_100th_failure(int failures, bool blocked) =>
        Assert.Equal(blocked, new User { FailedPasswords = failures }.IsPasswordBlocked);

    private static IEnumerable<string> Codes(
        string? password, int minLength = PasswordRules.DefaultMinLength, User? user = null, string tenant = "Acme Travel") =>
        PasswordRules.Check(
            password,
            user ?? new User { Email = "ada.lovelace.1815@example.test", FirstName = "Ada", LastName = "Lovelace" },
            new CurrentTenant(Guid.NewGuid(), "acme-hq", tenant, SignUpMode.Closed) { PasswordMinLength = minLength })
            .Select(error => error.Code);

    private sealed class CountingHasher : IPasswordHasher<User>
    {
        private readonly PasswordHasher<User> _hasher = new();

        public int Checks { get; private set; }

        public string HashPassword(User user, string password) => _hasher.HashPassword(user, password);

        public PasswordVerificationResult VerifyHashedPassword(User user, string hashedPassword, string providedPassword)
        {
            Checks++;
            return _hasher.VerifyHashedPassword(user, hashedPassword, providedPassword);
        }
    }
}
