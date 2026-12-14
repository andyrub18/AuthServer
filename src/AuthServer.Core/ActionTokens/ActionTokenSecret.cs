using System.Buffers.Text;
using System.Security.Cryptography;

namespace AuthServer.Core.ActionTokens;

/// <summary>
/// A link's secret: 32 random bytes, base64url in the link. Only its SHA-256 hash is stored (ADR-0003): with 256 bits of entropy
/// there's nothing for a slow password hash to protect.
/// </summary>
public static class ActionTokenSecret
{
    private const int Length = 32;

    public static string Create() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(Length));

    /// <summary>The hash to look the token up by, or false when <paramref name="secret"/> can't be one of ours.</summary>
    public static bool TryHash(string? secret, out byte[] hash)
    {
        hash = [];
        if (string.IsNullOrEmpty(secret) || secret.Length != Base64Url.GetEncodedLength(Length))
            return false;

        Span<byte> bytes = stackalloc byte[Length];
        if (Base64Url.DecodeFromChars(secret, bytes, out _, out var written) != System.Buffers.OperationStatus.Done || written != Length)
            return false;

        hash = SHA256.HashData(bytes);
        return true;
    }
}
