namespace AuthServer.Core.Clients;

public enum ClientType
{
    /// <summary>Runs where it can't keep a secret (browser, mobile, desktop). Protected by PKCE alone.</summary>
    Public,

    /// <summary>Runs on a server and authenticates with a client secret, in addition to PKCE.</summary>
    Confidential,

    /// <summary>
    /// A machine, with no user: gets tokens with its secret through the client credentials grant, for an API or for the admin API
    /// (ADR-0004). It has no redirect URIs and never signs a user in.
    /// </summary>
    Service,

    /// <summary>
    /// A product's API (a resource server): checks the access tokens sent to it at the introspection endpoint, with its secret
    /// (ADR-0005). Its client id is the audience it serves, which one of the tenant's API scopes names. It gets no tokens.
    /// </summary>
    Api,
}

/// <param name="ApiScopes">The scopes the client may ask for beyond openid, email, profile and offline_access. A service client may
/// also hold admin scopes (<see cref="AdminScopes"/>).</param>
/// <param name="HomeUri">Where people go back to after following an emailed link sent for this client (an invitation, say).</param>
public sealed record ClientInput(
    string ClientId,
    string DisplayName,
    ClientType Type,
    IReadOnlyCollection<string> RedirectUris,
    IReadOnlyCollection<string> PostLogoutRedirectUris,
    IReadOnlyCollection<string> ApiScopes,
    string? HomeUri = null);

/// <summary>What can change after creation. The client id and type are fixed, because apps depend on them.</summary>
public sealed record ClientUpdate(
    string DisplayName,
    IReadOnlyCollection<string> RedirectUris,
    IReadOnlyCollection<string> PostLogoutRedirectUris,
    IReadOnlyCollection<string> ApiScopes,
    string? HomeUri = null);

public sealed record ClientSummary(string Id, string ClientId, string? DisplayName, ClientType Type);

public sealed record ClientDetails(
    string Id,
    string ClientId,
    string? DisplayName,
    ClientType Type,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    IReadOnlyList<string> ApiScopes,
    string? HomeUri);

/// <param name="ClientSecret">Set for confidential, service and API clients. It is shown once and stored hashed.</param>
public sealed record CreatedClient(string Id, string ClientId, string? ClientSecret);

/// <summary>Where a person goes back to after following an emailed link: a client's redirect URI or home URL.</summary>
public sealed record ClientReturn(string ClientId, string DisplayName, string Uri);
