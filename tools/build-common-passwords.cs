// Builds AuthServer's list of common passwords (ADR-0024), from the repository's root:
//
//   dotnet run tools/build-common-passwords.cs
//
// It downloads two lists from one commit of SecLists, checks them, and writes src/AuthServer.Core/Users/CommonPasswords/list.txt.br.
// To take newer lists: change the commit and the two hashes, run it, and see what changed. The licenses are next to the file it writes.
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;

const string commit = "7b31b9561a0865b7a6c815c095e98d9db70c274e";
const string output = "src/AuthServer.Core/Users/CommonPasswords/list.txt.br";
const int shortest = 8;         // A tenant's lowest minimum length. A shorter word with digits around it isn't found (vision, ADR-0024's follow-ups).
const int mostUsed = 100_000;   // Of each list's passwords of that length, the most used first.
const int rare = 12;            // From this length on, all of them: few are common at all.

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
    while (await reader.ReadLineAsync() is { } password)
    {
        var length = password.EnumerateRunes().Count();
        if (length < shortest || (taken++ >= mostUsed && length < rare))
            continue;

        // As PasswordRules compares: NFC, then lower case.
        list.Add(Normalize(password).ToLowerInvariant());
    }
}

using var compressed = new MemoryStream();
using (var brotli = new BrotliStream(compressed, CompressionLevel.SmallestSize, leaveOpen: true))
    brotli.Write(Encoding.UTF8.GetBytes(string.Join('\n', list)));
File.WriteAllBytes(output, compressed.ToArray());
Console.WriteLine($"{output}: {list.Count:N0} passwords, {compressed.Length:N0} bytes.");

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
