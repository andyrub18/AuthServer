using System.Buffers.Text;
using System.Security.Cryptography;
using AuthServer.Core.ActionTokens;

namespace AuthServer.Tests;

public sealed class ActionTokenSecretTests
{
    [Fact]
    public void A_secret_is_32_random_bytes_in_base64url()
    {
        var secret = ActionTokenSecret.Create();

        Assert.Equal(43, secret.Length);
        Assert.Equal(32, Base64Url.DecodeFromChars(secret).Length);
        Assert.NotEqual(secret, ActionTokenSecret.Create());
    }

    [Fact]
    public void The_stored_hash_is_the_sha256_of_the_secret_s_bytes()
    {
        var secret = ActionTokenSecret.Create();

        Assert.True(ActionTokenSecret.TryHash(secret, out var hash));
        Assert.Equal(SHA256.HashData(Base64Url.DecodeFromChars(secret)), hash);
        Assert.True(ActionTokenSecret.TryHash(secret, out var again));
        Assert.Equal(hash, again);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("short")]
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")] // 44 characters: one too many.
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!")] // 43 characters, not base64url.
    [InlineData("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")] // padding is not base64url.
    public void Anything_else_is_refused_before_the_database(string? secret)
    {
        Assert.False(ActionTokenSecret.TryHash(secret, out var hash));
        Assert.Empty(hash);
    }
}
