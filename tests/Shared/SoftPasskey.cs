using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Identity;

namespace AuthServer.Testing;

/// <summary>
/// What a browser and a phone do with a passkey, for tests only (ADR-0026): one ES256 key for <paramref name="domain"/>, which makes
/// and signs WebAuthn answers, in the JSON that <c>js/passkeys.js</c> posts. As synced passkeys do, it sends no counter. A test spoils
/// one member to check its refusal. The server never signs: Identity's <c>PasskeyHandler</c> checks.
/// </summary>
public sealed class SoftPasskey(string domain = "localhost", string origin = "https://localhost")
{
    /// <summary>The authenticator's flag that says the person unlocked it, with a fingerprint, a face or a PIN.</summary>
    public const byte Verified = 0x04;

    private const byte Present = 0x01;
    private const byte BackupEligible = 0x08;
    private const byte BackedUp = 0x10;
    private const byte HasNewKey = 0x40;

    private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);

    public byte[] Id { get; init; } = RandomNumberGenerator.GetBytes(32);

    /// <summary>Whose passkey it is: the user's id, which the passkey sends back with each answer.</summary>
    public Guid UserId { get; set; }

    public string Origin { get; set; } = origin;

    /// <summary>How the browser says it reached the passkey. Nothing signs this: a caller can send anything.</summary>
    public string[] Transports { get; set; } = ["internal", "hybrid"];

    public bool CrossOrigin { get; set; }

    public byte Flags { get; set; } = Present | Verified | BackupEligible | BackedUp;

    /// <summary>A security key's counter. Zero: it doesn't count.</summary>
    public uint Count { get; set; }

    /// <summary>The answer to a page that adds a passkey, for the user its options name.</summary>
    public string Create(string optionsJson)
    {
        var options = JsonNode.Parse(optionsJson)!;
        UserId = Guid.Parse(Encoding.UTF8.GetString(FromBase64Url((string)options["user"]!["id"]!)));
        return Answer(new JsonObject
        {
            ["clientDataJSON"] = ToBase64Url(ClientData("webauthn.create", (string)options["challenge"]!)),
            ["attestationObject"] = ToBase64Url(AttestationObject()),
            ["transports"] = new JsonArray([.. Transports.Select(transport => JsonValue.Create(transport))]),
        });
    }

    /// <summary>The answer to a page that signs in, or asks for a second step.</summary>
    public string Sign(string optionsJson)
    {
        var client = ClientData("webauthn.get", (string)JsonNode.Parse(optionsJson)!["challenge"]!);
        var authenticator = AuthenticatorData(Flags);
        return Answer(new JsonObject
        {
            ["clientDataJSON"] = ToBase64Url(client),
            ["authenticatorData"] = ToBase64Url(authenticator),
            ["signature"] = ToBase64Url(_key.SignData(
                [.. authenticator, .. SHA256.HashData(client)], HashAlgorithmName.SHA256, DSASignatureFormat.Rfc3279DerSequence)),
            ["userHandle"] = ToBase64Url(Encoding.UTF8.GetBytes(UserId.ToString())),
        });
    }

    /// <summary>What the server stores for it, as Identity gives it once it checked <see cref="Create"/>'s answer.</summary>
    public UserPasskeyInfo ToStore() => new(
        Id, PublicKey(), DateTimeOffset.UtcNow, Count, ["internal", "hybrid"], isUserVerified: true, isBackupEligible: true, isBackedUp: true,
        AttestationObject(), clientDataJson: []);

    private string Answer(JsonObject response) => new JsonObject
    {
        ["id"] = ToBase64Url(Id),
        ["type"] = "public-key",
        ["clientExtensionResults"] = new JsonObject(),
        ["response"] = response,
    }.ToJsonString();

    private byte[] ClientData(string type, string challenge) => Encoding.UTF8.GetBytes(new JsonObject
    {
        ["type"] = type,
        ["challenge"] = challenge,
        ["origin"] = Origin,
        ["crossOrigin"] = CrossOrigin,
    }.ToJsonString());

    private byte[] AuthenticatorData(byte flags) =>
        [.. SHA256.HashData(Encoding.UTF8.GetBytes(domain)), flags, (byte)(Count >> 24), (byte)(Count >> 16), (byte)(Count >> 8), (byte)Count];

    // The key in COSE's form, and the authenticator's answer in CBOR, written by hand: a map of a few known members.
    private byte[] PublicKey()
    {
        var point = _key.ExportParameters(includePrivateParameters: false).Q;
        return [0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, .. CborBytes(point.X!), 0x22, .. CborBytes(point.Y!)];
    }

    private byte[] AttestationObject()
    {
        byte[] data = [.. AuthenticatorData((byte)(Flags | HasNewKey)), .. new byte[16], (byte)(Id.Length >> 8), (byte)Id.Length, .. Id, .. PublicKey()];
        return [0xA3, .. CborText("fmt"), .. CborText("none"), .. CborText("attStmt"), 0xA0, .. CborText("authData"), .. CborBytes(data)];
    }

    private static byte[] CborText(string text) => [(byte)(0x60 + text.Length), .. Encoding.UTF8.GetBytes(text)];

    private static byte[] CborBytes(byte[] bytes) => bytes.Length <= byte.MaxValue
        ? [0x58, (byte)bytes.Length, .. bytes]
        : [0x59, checked((byte)(bytes.Length >> 8)), (byte)bytes.Length, .. bytes];

    private static string ToBase64Url(byte[] bytes) => System.Buffers.Text.Base64Url.EncodeToString(bytes);

    private static byte[] FromBase64Url(string text) => System.Buffers.Text.Base64Url.DecodeFromChars(text);
}
