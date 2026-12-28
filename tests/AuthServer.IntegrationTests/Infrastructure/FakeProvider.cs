using System.Buffers.Text;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// What a provider says of the person who signs in there, and what a test spoils in it. The rest of the ID token is right unless it's
/// set here.
/// </summary>
/// <param name="Claims">The ID token's claims about the person: <c>sub</c>, <c>email</c>…</param>
public sealed record ProviderAnswer(Dictionary<string, object> Claims)
{
    public string? Issuer { get; init; }

    public string? Audience { get; init; }

    public string? Nonce { get; init; }

    /// <summary>The token ended this long ago.</summary>
    public TimeSpan? ExpiredFor { get; init; }

    /// <summary>The ID token has no signature (<c>alg: none</c>).</summary>
    public bool Unsigned { get; init; }

    /// <summary>The ID token says that it's signed (<c>alg: RS256</c>), and its signature is empty.</summary>
    public bool Stripped { get; init; }

    /// <summary>The ID token is signed with a key that the provider doesn't publish, under the name of one it does.</summary>
    public bool ForgedKey { get; init; }

    /// <summary>What the user info endpoint says; null for the ID token's own claims.</summary>
    public Dictionary<string, object>? UserInfo { get; init; }

    /// <summary>The <c>iss</c> of the answer in the browser (RFC 9207); null for none, as most providers do.</summary>
    public string? IssuerParameter { get; init; }
}

/// <summary>
/// An identity provider outside the server (ADR-0030), for the answers that another tenant of AuthServer never gives. It checks what the
/// server sends it, as a real one does: the client's secret, the redirect URI and PKCE.
/// </summary>
public sealed class FakeProvider : IDisposable
{
    private readonly ConcurrentDictionary<string, (Dictionary<string, string> Request, ProviderAnswer Answer)> _codes = new();
    private readonly ConcurrentDictionary<string, Dictionary<string, object>> _userInfo = new();
    private RSA _key = RSA.Create(2048);

    public FakeProvider(string issuer) => Issuer = issuer;

    public string Issuer { get; }

    /// <summary>The issuer its discovery document names; its own unless a test says otherwise.</summary>
    public string? PublishedIssuer { get; set; }

    /// <summary>The token endpoint its discovery document names, instead of its own.</summary>
    public string? PublishedTokenEndpoint { get; set; }

    /// <summary>Every client of a test has the same secret here: what matters is that the server sends it.</summary>
    public const string ClientSecret = "a secret the provider made";

    /// <summary>The provider answers no call at all.</summary>
    public bool Down { get; set; }

    /// <summary>The token endpoint answers with this error, and a text that quotes what it likes.</summary>
    public (string Error, string Description)? TokenError { get; set; }

    /// <summary>Signs with a new key from now on, and publishes only that one.</summary>
    public void ChangeKey()
    {
        _key = RSA.Create(2048);
        _keyId = Guid.NewGuid().ToString("N");
    }

    private string _keyId = Guid.NewGuid().ToString("N");

    /// <summary>
    /// The person signs in: the provider sends the browser back. Gives the path of the server's own address that it goes to.
    /// </summary>
    /// <param name="authorizeUrl">Where the server sent the browser.</param>
    public string SignIn(Uri authorizeUrl, ProviderAnswer answer)
    {
        var request = QueryHelpers.ParseQuery(authorizeUrl.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString());
        Assert.Equal("code", request["response_type"]);
        Assert.Equal("S256", request["code_challenge_method"]);

        var code = Guid.NewGuid().ToString("N");
        _codes[code] = (request, answer);
        return Back(request, ("code", code), ("iss", answer.IssuerParameter));
    }

    /// <summary>The provider sends the browser back with an error, and a text of its own.</summary>
    public static string Refuse(Uri authorizeUrl, string error, string description) =>
        Back(QueryHelpers.ParseQuery(authorizeUrl.Query).ToDictionary(pair => pair.Key, pair => pair.Value.ToString()),
            ("error", error), ("error_description", description));

    private static string Back(Dictionary<string, string> request, params (string Name, string? Value)[] parameters) =>
        Oidc.PathOf(new Uri(QueryHelpers.AddQueryString(
            request["redirect_uri"],
            parameters.Append((Name: "state", Value: request["state"])).Where(pair => pair.Value is not null).ToDictionary(pair => pair.Name, pair => pair.Value))));

    public async Task<HttpResponseMessage> AnswerAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (Down)
            throw new HttpRequestException("Connection refused");

        return request.RequestUri!.AbsoluteUri[Issuer.TrimEnd('/').Length..] switch
        {
            "/.well-known/openid-configuration" => Json(new Dictionary<string, object>
            {
                ["issuer"] = PublishedIssuer ?? Issuer,
                ["authorization_endpoint"] = $"{Issuer}/authorize",
                ["token_endpoint"] = PublishedTokenEndpoint ?? $"{Issuer}/token",
                ["userinfo_endpoint"] = $"{Issuer}/userinfo",
                ["jwks_uri"] = $"{Issuer}/keys",
                // The server must not follow it: one more address to call.
                ["pushed_authorization_request_endpoint"] = $"{Issuer}/par",
            }),
            "/keys" => Json(new { keys = new[] { PublicKey() } }),
            "/token" => await TokenAsync(request, cancellationToken),
            "/userinfo" => _userInfo.TryGetValue(request.Headers.Authorization?.Parameter ?? "", out var claims)
                ? Json(claims)
                : new HttpResponseMessage(HttpStatusCode.Unauthorized),
            _ => new HttpResponseMessage(HttpStatusCode.NotFound),
        };
    }

    private async Task<HttpResponseMessage> TokenAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        if (TokenError is { } refused)
            return Json(new { error = refused.Error, error_description = refused.Description }, HttpStatusCode.BadRequest);

        var form = QueryHelpers.ParseQuery(await request.Content!.ReadAsStringAsync(cancellationToken));
        // A code works once.
        if (!_codes.TryRemove(form["code"].ToString(), out var issued)
            || form["client_id"] != issued.Request["client_id"]
            || form["client_secret"] != ClientSecret
            || form["redirect_uri"] != issued.Request["redirect_uri"]
            || Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(form["code_verifier"].ToString()))) != issued.Request["code_challenge"])
            return Json(new { error = "invalid_grant" }, HttpStatusCode.BadRequest);

        var accessToken = Guid.NewGuid().ToString("N");
        _userInfo[accessToken] = issued.Answer.UserInfo ?? issued.Answer.Claims;
        return Json(new { access_token = accessToken, token_type = "Bearer", expires_in = 3600, id_token = IdToken(issued.Request, issued.Answer) });
    }

    private string IdToken(Dictionary<string, string> request, ProviderAnswer answer)
    {
        var now = DateTime.UtcNow;
        var expires = answer.ExpiredFor is { } ago ? now - ago : now.AddMinutes(5);
        var key = new RsaSecurityKey(answer.ForgedKey ? RSA.Create(2048) : _key) { KeyId = _keyId };
        var token = new JsonWebTokenHandler { SetDefaultTimesOnTokenCreation = false }.CreateToken(new SecurityTokenDescriptor
        {
            Issuer = answer.Issuer ?? Issuer,
            Audience = answer.Audience ?? request["client_id"],
            IssuedAt = expires.AddMinutes(-5),
            NotBefore = expires.AddMinutes(-5),
            Expires = expires,
            Claims = new Dictionary<string, object>(answer.Claims) { ["nonce"] = answer.Nonce ?? request["nonce"] },
            SigningCredentials = answer.Unsigned ? null : new SigningCredentials(key, SecurityAlgorithms.RsaSha256),
        });
        return answer.Stripped ? token[..(token.LastIndexOf('.') + 1)] : token;
    }

    private Dictionary<string, string> PublicKey()
    {
        var parameters = _key.ExportParameters(includePrivateParameters: false);
        return new Dictionary<string, string>
        {
            ["kty"] = "RSA",
            ["use"] = "sig",
            ["alg"] = "RS256",
            ["kid"] = _keyId,
            ["n"] = Base64Url.EncodeToString(parameters.Modulus),
            ["e"] = Base64Url.EncodeToString(parameters.Exponent),
        };
    }

    private static HttpResponseMessage Json(object body, HttpStatusCode status = HttpStatusCode.OK) => new(status) { Content = JsonContent.Create(body) };

    public void Dispose() => _key.Dispose();
}

/// <summary>
/// The network that the test servers' calls to identity providers go to, instead of the real one: the <see cref="FakeProvider"/>s by
/// their issuer, and the shared server itself, whose tenants can be providers too.
/// </summary>
public sealed class ProviderNetwork
{
    private readonly ConcurrentDictionary<string, FakeProvider> _providers = new();

    /// <summary>The provider at <paramref name="issuer"/>, one for each.</summary>
    public FakeProvider At(string issuer) => _providers.GetOrAdd(issuer, _ => new FakeProvider(issuer));

    /// <summary>The handler for the server's own key; <paramref name="server"/> gives the shared server's, once it runs.</summary>
    public HttpMessageHandler Handler(Func<HttpMessageHandler> server) => new Routed(this, new Lazy<HttpMessageInvoker>(() => new HttpMessageInvoker(server())));

    private sealed class Routed(ProviderNetwork network, Lazy<HttpMessageInvoker> server) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var address = request.RequestUri!;
            if (address.Host == "localhost")
                return await server.Value.SendAsync(request, cancellationToken);

            var provider = network._providers.Values.FirstOrDefault(candidate => address.AbsoluteUri.StartsWith(candidate.Issuer + "/", StringComparison.Ordinal))
                ?? throw new HttpRequestException($"No such host: {address.Host}");
            var response = await provider.AnswerAsync(request, cancellationToken);
            response.RequestMessage = request;
            return response;
        }
    }
}
