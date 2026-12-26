using System.IO.Compression;
using System.Text;

namespace AuthServer.Core.Users;

/// <summary>
/// The passwords that many people use (ADR-0024), and the shorter words that they put digits around (ADR-0025), from a list built by
/// <c>tools/build-common-passwords.cs</c>. It is read once, when the first password is set, and stays in memory (about 15 MB). Nothing
/// asks an outside service.
/// </summary>
internal static class CommonPasswords
{
    private const string Resource = "AuthServer.Core.CommonPasswords.txt.br";

    private static readonly Lazy<HashSet<string>> List = new(Read);

    /// <summary>The list's passwords and words, in NFC and lower case.</summary>
    internal static IReadOnlyCollection<string> All => List.Value;

    /// <param name="password">In NFC and lower case (<see cref="PasswordText"/>), as the list is.</param>
    public static bool Contains(string password) => List.Value.Contains(password);

    private static HashSet<string> Read()
    {
        using var resource = typeof(CommonPasswords).Assembly.GetManifestResourceStream(Resource)
            ?? throw new InvalidOperationException($"The assembly has no {Resource}.");
        using var reader = new StreamReader(new BrotliStream(resource, CompressionMode.Decompress), Encoding.UTF8);

        var passwords = new HashSet<string>(230_000, StringComparer.Ordinal);
        while (reader.ReadLine() is { } password)
            passwords.Add(password);
        return passwords;
    }
}
