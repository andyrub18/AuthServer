using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Core.Audit;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.Clients;

/// <summary>
/// Creates and edits the applications that sign users in through this server, the service clients that call APIs, and the APIs that
/// check tokens.
/// </summary>
public sealed class ClientService(IOpenIddictApplicationManager applications, IOpenIddictScopeManager scopes, AuditService audit)
{
    // Clients that sign users in may ask for the standard identity scopes; API scopes are granted one by one.
    // They revoke their own tokens, as when a user signs out (ADR-0005).
    private static readonly string[] SignInPermissions =
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
    ];

    // A service client only gets tokens for itself, with its secret, and may give them back.
    private static readonly string[] ServicePermissions =
    [
        Permissions.Endpoints.Token,
        Permissions.Endpoints.Revocation,
        Permissions.GrantTypes.ClientCredentials,
    ];

    // An API only checks the access tokens sent to it (ADR-0005).
    private static readonly string[] ApiPermissions =
    [
        Permissions.Endpoints.Introspection,
    ];

    // Stored in the application's custom properties: OpenIddict has no field for it.
    private const string HomeUriProperty = "authserver_home_uri";

    public async Task<IReadOnlyList<ClientSummary>> ListAsync(CancellationToken cancellationToken = default)
    {
        var clients = new List<ClientSummary>();

        await foreach (var application in applications.ListAsync(count: null, offset: null, cancellationToken))
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, cancellationToken);
            clients.Add(new ClientSummary(
                await applications.GetIdAsync(application, cancellationToken) ?? string.Empty,
                descriptor.ClientId ?? string.Empty,
                descriptor.DisplayName,
                ToClientType(descriptor)));
        }

        return clients;
    }

    public async Task<ClientDetails?> FindAsync(string id, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByIdAsync(id, cancellationToken);
        if (application is null)
            return null;

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);

        return new ClientDetails(
            id,
            descriptor.ClientId ?? string.Empty,
            descriptor.DisplayName,
            ToClientType(descriptor),
            [.. descriptor.RedirectUris.Select(uri => uri.OriginalString).Order()],
            [.. descriptor.PostLogoutRedirectUris.Select(uri => uri.OriginalString).Order()],
            [.. ApiScopesOf(descriptor).Order()],
            HomeUriOf(descriptor));
    }

    /// <summary>
    /// Where a person goes back to after following a link sent for the client <paramref name="clientId"/>: <paramref name="redirectUri"/>,
    /// which must be one of the client's redirect URIs, or else the client's home URL. Null when the client doesn't exist, signs no one
    /// in, or the redirect URI isn't one of its own.
    /// </summary>
    public async Task<ClientReturn?> FindReturnAsync(string clientId, string? redirectUri, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByClientIdAsync(clientId, cancellationToken);
        if (application is null)
            return null;

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        if (ToClientType(descriptor) is ClientType.Service or ClientType.Api)
            return null;

        var uri = redirectUri;
        if (uri is not null && !descriptor.RedirectUris.Any(registered => registered.OriginalString == uri))
            return null;

        // Shown as a link on a page: a web address only, never an app's custom scheme or a script.
        uri ??= HomeUriOf(descriptor);
        return uri is null || !IsWebUri(uri)
            ? null
            : new ClientReturn(descriptor.ClientId ?? clientId, descriptor.DisplayName ?? clientId, uri);
    }

    public async Task<AdminResult<CreatedClient>> CreateAsync(ClientInput input, CancellationToken cancellationToken = default)
    {
        var errors = Validate(input.Type, input.ClientId, input.RedirectUris, input.PostLogoutRedirectUris, input.ApiScopes, input.HomeUri);
        if (errors.Count == 0 && input.Type is ClientType.Api && !await IsAudienceAsync(input.ClientId.Trim(), cancellationToken))
            errors.Add($"An API client's id is the audience it checks tokens for: first create an API scope whose API is '{input.ClientId.Trim()}'.");
        if (errors.Count > 0)
            return AdminResult<CreatedClient>.Failure(errors);

        var clientId = input.ClientId.Trim();
        var secret = input.Type is ClientType.Public ? null : GenerateSecret();

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = secret,
            ClientType = input.Type is ClientType.Public ? ClientTypes.Public : ClientTypes.Confidential,
            // No consent screen yet: these are first-party apps, so consent is implied.
            ConsentType = ConsentTypes.Implicit,
            DisplayName = input.DisplayName.Trim(),
        };
        Apply(descriptor, input.Type, input.RedirectUris, input.PostLogoutRedirectUris, input.ApiScopes, input.HomeUri);

        try
        {
            var application = await applications.CreateAsync(descriptor, cancellationToken);
            var id = await applications.GetIdAsync(application, cancellationToken) ?? string.Empty;
            await audit.RecordAsync(new AuditRecord(AuditActions.ClientCreated, AuditSubject.Client(clientId), Data: TypeData(input.Type)));
            return AdminResult<CreatedClient>.Success(new CreatedClient(id, clientId, secret));
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult<CreatedClient>.Failure(MessagesOf(exception));
        }
    }

    public async Task<AdminResult> UpdateAsync(string id, ClientUpdate update, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByIdAsync(id, cancellationToken);
        if (application is null)
            return AdminResult.Failure("The client no longer exists.");

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        var type = ToClientType(descriptor);

        var errors = Validate(type, descriptor.ClientId, update.RedirectUris, update.PostLogoutRedirectUris, update.ApiScopes, update.HomeUri);
        if (errors.Count > 0)
            return AdminResult.Failure(errors);

        // The descriptor still carries the stored (hashed) secret, so OpenIddict keeps it unchanged.
        descriptor.DisplayName = update.DisplayName.Trim();
        Apply(descriptor, type, update.RedirectUris, update.PostLogoutRedirectUris, update.ApiScopes, update.HomeUri);

        try
        {
            await applications.UpdateAsync(application, descriptor, cancellationToken);
            await audit.RecordAsync(new AuditRecord(AuditActions.ClientUpdated, AuditSubject.Client(descriptor.ClientId!), Data: TypeData(type)));
            return AdminResult.Success();
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult.Failure(MessagesOf(exception));
        }
    }

    // The kind of client, as audit events name it (ADR-0006).
    private static Dictionary<string, string> TypeData(ClientType type) => new() { ["type"] = type.ToString().ToLowerInvariant() };

    internal static List<string> Validate(
        ClientType type,
        string? clientId,
        IReadOnlyCollection<string> redirectUris,
        IReadOnlyCollection<string> postLogoutRedirectUris,
        IReadOnlyCollection<string> apiScopes,
        string? homeUri)
    {
        var errors = new List<string>();

        if (!Enum.IsDefined(type))
            errors.Add("The client type is not valid.");

        if (string.IsNullOrWhiteSpace(clientId))
            errors.Add("A client id is required.");
        else if (Guid.TryParse(clientId.Trim(), out _))
            // A service client's id is its tokens' subject (RFC 9068), and users' subjects are GUIDs: the two must never meet.
            errors.Add("A client id can't be a GUID: users' ids are, and a client's id can be the subject of its tokens.");

        if (type is ClientType.Service)
        {
            if (redirectUris.Count > 0 || postLogoutRedirectUris.Count > 0)
                errors.Add("A service client signs no one in, so it has no redirect URIs.");
            if (!string.IsNullOrWhiteSpace(homeUri))
                errors.Add("A service client signs no one in, so it has no home URL.");
        }
        else if (type is ClientType.Api)
        {
            if (redirectUris.Count > 0 || postLogoutRedirectUris.Count > 0 || !string.IsNullOrWhiteSpace(homeUri))
                errors.Add("An API client signs no one in, so it has no redirect URIs and no home URL.");
            if (apiScopes.Count > 0)
                errors.Add("An API client gets no tokens, so it asks for no scopes.");
            if (string.Equals(clientId?.Trim(), AdminScopes.Audience, StringComparison.Ordinal))
                errors.Add($"'{AdminScopes.Audience}' is the admin API: an API client can't use that id.");
        }
        else
        {
            if (redirectUris.Count == 0)
                errors.Add("At least one redirect URI is required.");
            if (apiScopes.Any(AdminScopes.IsReserved))
                errors.Add("Only service clients may call the admin API.");
        }

        foreach (var scope in apiScopes.Where(scope => AdminScopes.IsReserved(scope) && !AdminScopes.All.Contains(scope)))
            errors.Add($"'{scope}' is not an admin API scope.");

        foreach (var uri in redirectUris.Concat(postLogoutRedirectUris))
        {
            if (!IsAbsolute(uri))
                errors.Add($"'{uri}' is not an absolute URI.");
        }

        if (!string.IsNullOrWhiteSpace(homeUri) && !IsWebUri(homeUri.Trim()))
            errors.Add($"'{homeUri}' is not an http or https URL.");

        return errors;
    }

    // On Linux and macOS, .NET reads "/callback" as an absolute file:///callback URI, hence the IsFile check.
    private static bool IsAbsolute(string uri) => Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && !parsed.IsFile;

    private static bool IsWebUri(string uri) =>
        Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && (parsed.Scheme == Uri.UriSchemeHttps || parsed.Scheme == Uri.UriSchemeHttp);

    private static void Apply(
        OpenIddictApplicationDescriptor descriptor,
        ClientType type,
        IEnumerable<string> redirectUris,
        IEnumerable<string> postLogoutRedirectUris,
        IEnumerable<string> apiScopes,
        string? homeUri)
    {
        descriptor.RedirectUris.Clear();
        descriptor.RedirectUris.UnionWith(redirectUris.Select(uri => new Uri(uri, UriKind.Absolute)));

        descriptor.PostLogoutRedirectUris.Clear();
        descriptor.PostLogoutRedirectUris.UnionWith(postLogoutRedirectUris.Select(uri => new Uri(uri, UriKind.Absolute)));

        descriptor.Permissions.Clear();
        descriptor.Permissions.UnionWith(type switch
        {
            ClientType.Service => ServicePermissions,
            ClientType.Api => ApiPermissions,
            _ => SignInPermissions,
        });
        descriptor.Permissions.UnionWith(apiScopes.Select(scope => Permissions.Prefixes.Scope + scope));

        if (string.IsNullOrWhiteSpace(homeUri))
            descriptor.Properties.Remove(HomeUriProperty);
        else
            descriptor.Properties[HomeUriProperty] = JsonSerializer.SerializeToElement(homeUri.Trim());
    }

    private static IEnumerable<string> ApiScopesOf(OpenIddictApplicationDescriptor descriptor) =>
        descriptor.Permissions
            .Where(permission => permission.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
            .Select(permission => permission[Permissions.Prefixes.Scope.Length..])
            .Where(scope => scope is not (Scopes.Email or Scopes.Profile));

    private static string? HomeUriOf(OpenIddictApplicationDescriptor descriptor) =>
        descriptor.Properties.TryGetValue(HomeUriProperty, out var value) && value.ValueKind is JsonValueKind.String ? value.GetString() : null;

    private static ClientType ToClientType(OpenIddictApplicationDescriptor descriptor) =>
        descriptor.Permissions.Contains(Permissions.GrantTypes.ClientCredentials) ? ClientType.Service
        : descriptor.Permissions.Contains(Permissions.Endpoints.Introspection) ? ClientType.Api
        : descriptor.ClientType == ClientTypes.Confidential ? ClientType.Confidential
        : ClientType.Public;

    // An API scope of this tenant names the audience (its resource): tokens are issued for it.
    private async Task<bool> IsAudienceAsync(string audience, CancellationToken cancellationToken)
    {
        await foreach (var _ in scopes.FindByResourceAsync(audience, cancellationToken))
            return true;

        return false;
    }

    private static string GenerateSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static IEnumerable<string> MessagesOf(OpenIddictExceptions.ValidationException exception) =>
        exception.Results.Select(result => result.ErrorMessage ?? "The client is not valid.");
}
