namespace AuthServer.Core.Clients;

public enum ClientType
{
    /// <summary>Runs where it can't keep a secret (browser, mobile, desktop). Protected by PKCE alone.</summary>
    Public,

    /// <summary>Runs on a server and authenticates with a client secret, in addition to PKCE.</summary>
    Confidential,
}

public sealed record ClientInput(
    string ClientId,
    string DisplayName,
    ClientType Type,
    IReadOnlyCollection<string> RedirectUris,
    IReadOnlyCollection<string> PostLogoutRedirectUris,
    IReadOnlyCollection<string> ApiScopes);

/// <summary>What can change after creation. The client id and type are fixed, because apps depend on them.</summary>
public sealed record ClientUpdate(
    string DisplayName,
    IReadOnlyCollection<string> RedirectUris,
    IReadOnlyCollection<string> PostLogoutRedirectUris,
    IReadOnlyCollection<string> ApiScopes);

public sealed record ClientSummary(string Id, string ClientId, string? DisplayName, ClientType Type);

public sealed record ClientDetails(
    string Id,
    string ClientId,
    string? DisplayName,
    ClientType Type,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> ApiScopes);

/// <param name="ClientSecret">Only set for confidential clients. It is shown once and stored hashed.</param>
public sealed record CreatedClient(string Id, string ClientId, string? ClientSecret);
