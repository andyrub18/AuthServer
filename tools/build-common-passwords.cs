// Builds AuthServer's list of common passwords (ADR-0024, ADR-0025), from the repository's root:
//
//   dotnet run tools/build-common-passwords.cs
//
// It downloads two lists from one commit of SecLists, checks them, and writes src/AuthServer.Core/Users/CommonPasswords/list.txt.br.
// To take newer lists: change the commit and the two hashes, run it, and see what changed. The licenses are next to the file it writes.
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

const string commit = "7b31b9561a0865b7a6c815c095e98d9db70c274e";
const string output = "src/AuthServer.Core/Users/CommonPasswords/list.txt.br";
const int shortest = 8;         // A tenant's lowest minimum length.
const int mostUsed = 100_000;   // Of each list's passwords of that length, the most used first.
const int rare = 12;            // From this length on, all of them: few are common at all.
const int shortestWord = 4;     // A shorter word is too common in good passwords to mean anything.
const int mostUsedWords = 10_000; // Of each list's words from that length to the shortest password's: what people put digits around.

(string Path, string Sha256)[] sources =
[
    ("Passwords/Common-Credentials/xato-net-10-million-passwords-1000000.txt", "424a3e03a17df0a2bc2b3ca749d81b04e79d59cb7aeec8876a5a3f308d0caf51"),
    ("Passwords/Common-Credentials/Pwdb_top-1000000.txt", "e9a88f67aafe65496682dc374559ee714e978bee50314767494c3e37a18c9fc8"),
];

if (!Directory.Exists(Path.GetDirectoryName(output)))
    throw new DirectoryNotFoundException("Run this from the repository's root.");

using var http = new HttpClient();
var list = new SortedSet<string>(StringComparer.Ordinal);
foreach (var (path, sha256) in sources)
{
    var bytes = await http.GetByteArrayAsync($"https://raw.githubusercontent.com/danielmiessler/SecLists/{commit}/{path}");
    if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != sha256)
        throw new InvalidDataException($"{path} isn't the file this script was written for.");

    using var reader = new StreamReader(new MemoryStream(bytes), Encoding.UTF8);
    var taken = 0;
    var words = new HashSet<string>(StringComparer.Ordinal);
    while (await reader.ReadLineAsync() is { } line)
    {
        // As PasswordRules compares: NFC, then lower case.
        var password = Normalize(line).ToLowerInvariant();

        // The word inside every entry, so "dragon123" counts for "dragon".
        var word = WithoutEnds(password);
        if (words.Count < mostUsedWords && Length(word) is >= shortestWord and < shortest)
            words.Add(word);

        var length = Length(line);
        if (length >= shortest && (taken++ < mostUsed || length >= rare))
            list.Add(password);
    }

    list.UnionWith(words);
}

using var compressed = new MemoryStream();
using (var brotli = new BrotliStream(compressed, CompressionLevel.SmallestSize, leaveOpen: true))
    brotli.Write(Encoding.UTF8.GetBytes(string.Join('\n', list)));
File.WriteAllBytes(output, compressed.ToArray());
Console.WriteLine($"{output}: {list.Count:N0} passwords, {compressed.Length:N0} bytes.");

static int Length(string text) => text.EnumerateRunes().Count();

// As Core's PasswordText.WithoutEnds, which a unit test holds every word of the list to: from the first letter to the last, with that
// one's marks.
static string WithoutEnds(string text)
{
    int start = -1, end = 0, at = 0;
    var afterLetter = false;
    foreach (var rune in text.EnumerateRunes())
    {
        var isLetter = Rune.IsLetter(rune);
        if (isLetter && start < 0)
            start = at;

        at += rune.Utf16SequenceLength;
        afterLetter = isLetter || (afterLetter && Rune.GetUnicodeCategory(rune) is
            UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark);
        if (afterLetter)
            end = at;
    }

    return start < 0 ? string.Empty : text[start..end];
}

static string Normalize(string password)
{
    try
    {
        return password.Normalize(NormalizationForm.FormC);
    }
    catch (ArgumentException)
    {
        return password;
    }
}
