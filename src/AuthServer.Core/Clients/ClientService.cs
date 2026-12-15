using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Json;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.Clients;

/// <summary>
/// Creates and edits the applications that sign users in through this server, the service clients that call APIs, and the APIs that
/// check tokens.
/// </summary>
public sealed class ClientService(
    IOpenIddictApplicationManager applications,
    IOpenIddictScopeManager scopes,
    IOpenIddictTokenManager tokens,
    ITenantContext tenantContext,
    AuditService audit)
{
    public static readonly AdminError NotFound = new("client.not_found", "No client has this id in this tenant.");
    public static readonly AdminError IdTaken = new("client.id_taken", "A client with this client id already exists.");
    public static readonly AdminError NoSecret = new("client.no_secret", "A public client has no secret.");

    /// <summary>The admin API leaves clients that hold admin scopes to the console (ADR-0007).</summary>
    public static readonly AdminError Protected = new("client.protected", "This client holds admin API scopes: manage it in the console.");

    /// <summary>The admin API grants no admin scope: a leaked secret must not mint admin credentials (ADR-0007).</summary>
    public const string AdminScopesRefused = "The admin API grants no admin scope: the console does.";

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

    /// <summary>Every client of the tenant, with its details, by client id: a tenant has few.</summary>
    public async Task<IReadOnlyList<ClientDetails>> ListDetailsAsync(CancellationToken cancellationToken = default)
    {
        var clients = new List<ClientDetails>();

        await foreach (var application in applications.ListAsync(count: null, offset: null, cancellationToken))
        {
            var descriptor = new OpenIddictApplicationDescriptor();
            await applications.PopulateAsync(descriptor, application, cancellationToken);
            clients.Add(Details(await applications.GetIdAsync(application, cancellationToken) ?? string.Empty, descriptor));
        }

        return [.. clients.OrderBy(client => client.ClientId, StringComparer.Ordinal)];
    }

    public async Task<ClientDetails?> FindAsync(string id, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByIdAsync(id, cancellationToken);
        if (application is null)
            return null;

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        return Details(id, descriptor);
    }

    /// <summary>Whether the client holds an admin API scope, which puts it out of the admin API's reach (ADR-0007).</summary>
    public static bool HoldsAdminScope(IEnumerable<string> apiScopes) => apiScopes.Any(AdminScopes.IsReserved);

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

    public Task<AdminResult<CreatedClient>> CreateAsync(ClientInput input, CancellationToken cancellationToken = default) =>
        CreateAsync(input, forAdminApi: false, cancellationToken);

    /// <param name="forAdminApi">The admin API's rules (ADR-0007): no admin scope.</param>
    public async Task<AdminResult<CreatedClient>> CreateAsync(ClientInput input, bool forAdminApi, CancellationToken cancellationToken = default)
    {
        if (forAdminApi && HoldsAdminScope(input.ApiScopes))
            return AdminResult<CreatedClient>.Failure(AdminScopesRefused);

        return await CreateAsync(input, input.Type is ClientType.Public ? null : GenerateSecret(), returnSecret: true, cancellationToken);
    }

    /// <summary>
    /// Seeding (ADR-0009): creates a client with the secret a seed file gives, which its owner already holds, so it isn't returned.
    /// Admin scopes are allowed, as in the console. Only Core's seeding calls it: the admin API and the console never set a secret.
    /// </summary>
    internal async Task<AdminResult<CreatedClient>> CreateWithSecretAsync(
        ClientInput input, string? secret, CancellationToken cancellationToken = default)
    {
        if (GivenSecretError(input.Type, secret) is { } error)
            return AdminResult<CreatedClient>.Failure(error);

        // Seeding leaves a client that exists as it is (ADR-0009), so it's found before anything is checked against the tenant's
        // scopes: a scope changed since the client was seeded must not stop the server's next start.
        if (!string.IsNullOrWhiteSpace(input.ClientId) && await applications.FindByClientIdAsync(input.ClientId.Trim(), cancellationToken) is not null)
            return AdminResult<CreatedClient>.Failure(IdTaken);

        return await CreateAsync(input, secret, returnSecret: false, cancellationToken);
    }

    /// <summary>The shortest secret a seed file may give a client (ADR-0009): a GUID's 32 hex digits.</summary>
    internal const int MinGivenSecretLength = 32;

    /// <summary>What's wrong with a secret given for a client of type <paramref name="type"/>; null when nothing is. Never quotes it.</summary>
    internal static string? GivenSecretError(ClientType type, string? secret) =>
        type is ClientType.Public
            ? secret is null ? null : "A public client has no secret."
            : string.IsNullOrEmpty(secret) ? "A secret is required: confidential, service and API clients authenticate with one."
            : secret.Length < MinGivenSecretLength ? $"A secret has at least {MinGivenSecretLength} characters."
            : null;

    // The secret is null for a public client. A new random one is returned, to be shown once; a seed file's isn't (ADR-0009).
    private async Task<AdminResult<CreatedClient>> CreateAsync(
        ClientInput input, string? secret, bool returnSecret, CancellationToken cancellationToken)
    {
        var errors = Validate(input.Type, input.ClientId, input.RedirectUris, input.PostLogoutRedirectUris, input.ApiScopes, input.HomeUri);
        errors.AddRange(MoreErrors(input.DisplayName, input.ApiScopes));
        if (errors.Count == 0 && input.Type is ClientType.Api && !await IsAudienceAsync(input.ClientId.Trim(), cancellationToken))
            errors.Add($"An API client's id is the audience it checks tokens for: first create an API scope whose API is '{input.ClientId.Trim()}'.");
        if (errors.Count > 0)
            return AdminResult<CreatedClient>.Failure(errors);

        var clientId = input.ClientId.Trim();
        if (await applications.FindByClientIdAsync(clientId, cancellationToken) is not null)
            return AdminResult<CreatedClient>.Failure(IdTaken);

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
            return AdminResult<CreatedClient>.Success(new CreatedClient(id, clientId, returnSecret ? secret : null));
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult<CreatedClient>.Failure(MessagesOf(exception));
        }
    }

    public Task<AdminResult<string?>> UpdateAsync(string id, ClientUpdate update, CancellationToken cancellationToken = default) =>
        UpdateAsync(id, update, forAdminApi: false, cancellationToken);

    /// <summary>
    /// Changes a client. A client given its first admin scope gets a new secret, returned and shown once: a secret someone learned
    /// before, such as the admin API caller that created the client, must not call the admin API (ADR-0007). Null otherwise.
    /// </summary>
    /// <param name="forAdminApi">
    /// The admin API's rules (ADR-0007): no admin scope, and no change to a client that holds one. Checked on the stored client this
    /// call writes, so a grant made in between fails OpenIddict's concurrency check instead of slipping through.
    /// </param>
    public async Task<AdminResult<string?>> UpdateAsync(
        string id, ClientUpdate update, bool forAdminApi, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByIdAsync(id, cancellationToken);
        if (application is null)
            return AdminResult<string?>.Failure(NotFound);

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        var type = ToClientType(descriptor);
        var heldAdminScope = HoldsAdminScope(ApiScopesOf(descriptor));

        if (forAdminApi && heldAdminScope)
            return AdminResult<string?>.Failure(Protected);
        if (forAdminApi && HoldsAdminScope(update.ApiScopes))
            return AdminResult<string?>.Failure(AdminScopesRefused);

        var errors = Validate(type, descriptor.ClientId, update.RedirectUris, update.PostLogoutRedirectUris, update.ApiScopes, update.HomeUri);
        errors.AddRange(MoreErrors(update.DisplayName, update.ApiScopes));
        if (errors.Count > 0)
            return AdminResult<string?>.Failure(errors);

        // The descriptor still carries the stored (hashed) secret, so OpenIddict keeps it unchanged.
        descriptor.DisplayName = update.DisplayName.Trim();
        Apply(descriptor, type, update.RedirectUris, update.PostLogoutRedirectUris, update.ApiScopes, update.HomeUri);

        try
        {
            await applications.UpdateAsync(application, descriptor, cancellationToken);
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult<string?>.Failure(MessagesOf(exception));
        }

        await audit.RecordAsync(new AuditRecord(AuditActions.ClientUpdated, AuditSubject.Client(descriptor.ClientId!), Data: TypeData(type)));

        if (heldAdminScope || !HoldsAdminScope(update.ApiScopes))
            return AdminResult<string?>.Success(null);

        return AdminResult<string?>.Success(await ReplaceSecretAsync(application, descriptor.ClientId!, id, type, cancellationToken));
    }

    /// <summary>
    /// Deletes a client. OpenIddict deletes its grants and tokens with it, in one transaction, so nothing it was given keeps working.
    /// </summary>
    /// <param name="forAdminApi">The admin API's rules (ADR-0007): a client that holds an admin scope stays.</param>
    public async Task<AdminResult> DeleteAsync(string id, bool forAdminApi, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByIdAsync(id, cancellationToken);
        if (application is null)
            return AdminResult.Failure(NotFound);

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        if (forAdminApi && HoldsAdminScope(ApiScopesOf(descriptor)))
            return AdminResult.Failure(Protected);

        await applications.DeleteAsync(application, cancellationToken);
        await audit.RecordAsync(new AuditRecord(AuditActions.ClientDeleted, AuditSubject.Client(descriptor.ClientId!),
            Data: TypeData(ToClientType(descriptor))));
        return AdminResult.Success();
    }

    /// <summary>
    /// Replaces a client's secret at once: OpenIddict keeps one, hashed. The client's own tokens (a service client's, whose subject is
    /// its client id) are revoked with the old secret. Users' tokens stay; refreshing them needs the new secret. Returns the new
    /// secret, shown once.
    /// </summary>
    /// <param name="forAdminApi">The admin API's rules (ADR-0007): a client that holds an admin scope keeps its secret.</param>
    public async Task<AdminResult<string>> RotateSecretAsync(string id, bool forAdminApi, CancellationToken cancellationToken = default)
    {
        var application = await applications.FindByIdAsync(id, cancellationToken);
        if (application is null)
            return AdminResult<string>.Failure(NotFound);

        var descriptor = new OpenIddictApplicationDescriptor();
        await applications.PopulateAsync(descriptor, application, cancellationToken);
        if (forAdminApi && HoldsAdminScope(ApiScopesOf(descriptor)))
            return AdminResult<string>.Failure(Protected);

        var type = ToClientType(descriptor);
        if (type is ClientType.Public)
            return AdminResult<string>.Failure(NoSecret);

        return AdminResult<string>.Success(await ReplaceSecretAsync(application, descriptor.ClientId!, id, type, cancellationToken));
    }

    // A new secret, hashed by OpenIddict on the same tracked client (its concurrency check applies), and the client's own tokens
    // revoked with the old one.
    private async Task<string> ReplaceSecretAsync(object application, string clientId, string id, ClientType type, CancellationToken cancellationToken)
    {
        var secret = GenerateSecret();
        await applications.UpdateAsync(application, secret, cancellationToken);

        // Not cancellable: once the secret has changed, what the old one got must stop with it.
        await tokens.RevokeAsync(subject: clientId, client: id, status: null, type: null, CancellationToken.None);

        await audit.RecordAsync(new AuditRecord(AuditActions.ClientSecretRotated, AuditSubject.Client(clientId), Data: TypeData(type)));
        return secret;
    }

    // Rules beyond the static ones: the display name, which only the console's form checked before the admin API, and the tenant.
    private List<string> MoreErrors(string? displayName, IReadOnlyCollection<string> apiScopes)
    {
        var errors = new List<string>();
        if (string.IsNullOrWhiteSpace(displayName))
            errors.Add("A display name is required.");
        if (apiScopes.Contains(AdminScopes.TenantsManage) && tenantContext.Current?.IsSystem != true)
            errors.Add($"'{AdminScopes.TenantsManage}' manages tenants: only the operators' service clients may hold it.");
        return errors;
    }

    private static ClientDetails Details(string id, OpenIddictApplicationDescriptor descriptor) => new(
        id,
        descriptor.ClientId ?? string.Empty,
        descriptor.DisplayName,
        ToClientType(descriptor),
        [.. descriptor.RedirectUris.Select(uri => uri.OriginalString).Order()],
        [.. descriptor.PostLogoutRedirectUris.Select(uri => uri.OriginalString).Order()],
        [.. ApiScopesOf(descriptor).Order()],
        HomeUriOf(descriptor));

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
            else if (!IsRedirectScheme(uri))
                errors.Add($"'{uri}' must use https, http, or an app's own scheme with a dot in it, such as com.example.app:/callback.");
        }

        if (!string.IsNullOrWhiteSpace(homeUri) && !IsWebUri(homeUri.Trim()))
            errors.Add($"'{homeUri}' is not an http or https URL.");

        return errors;
    }

    // On Linux and macOS, .NET reads "/callback" as an absolute file:///callback URI, hence the IsFile check.
    private static bool IsAbsolute(string uri) => Uri.TryCreate(uri, UriKind.Absolute, out var parsed) && !parsed.IsFile;

    // OpenIddict's form_post page posts to the redirect URI from AuthServer's own origin: a javascript: or data: URI would run there.
    // Web addresses, and an app's private-use scheme (RFC 8252, section 7.1: a reversed domain name, so it has a dot), nothing else.
    private static bool IsRedirectScheme(string uri) =>
        Uri.TryCreate(uri, UriKind.Absolute, out var parsed)
        && (parsed.Scheme == Uri.UriSchemeHttps || parsed.Scheme == Uri.UriSchemeHttp || parsed.Scheme.Contains('.', StringComparison.Ordinal));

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
