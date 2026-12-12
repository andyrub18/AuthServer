using System.Buffers.Text;
using System.Security.Cryptography;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.Clients;

/// <summary>Creates and edits the applications that sign users in through this server.</summary>
public sealed class ClientService(IOpenIddictApplicationManager applications)
{
    // Every client may ask for the standard identity scopes; API scopes are granted one by one.
    private static readonly string[] StandardPermissions =
    [
        Permissions.Endpoints.Authorization,
        Permissions.Endpoints.Token,
        Permissions.Endpoints.EndSession,
        Permissions.GrantTypes.AuthorizationCode,
        Permissions.GrantTypes.RefreshToken,
        Permissions.ResponseTypes.Code,
        Permissions.Scopes.Email,
        Permissions.Scopes.Profile,
    ];

    public async Task<IReadOnlyList<ClientSummary>> ListAsync(CancellationToken cancellationToken = default)
    {
        var clients = new List<ClientSummary>();

        await foreach (var application in applications.ListAsync(count: null, offset: null, cancellationToken))
        {
            clients.Add(new ClientSummary(
                await applications.GetIdAsync(application, cancellationToken) ?? string.Empty,
                await applications.GetClientIdAsync(application, cancellationToken) ?? string.Empty,
                await applications.GetDisplayNameAsync(application, cancellationToken),
                ToClientType(await applications.GetClientTypeAsync(application, cancellationToken))));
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
            ToClientType(descriptor.ClientType),
            [.. descriptor.RedirectUris.Select(uri => uri.OriginalString).Order()],
            [.. descriptor.PostLogoutRedirectUris.Select(uri => uri.OriginalString).Order()],
            [.. ApiScopesOf(descriptor).Order()]);
    }

    public async Task<AdminResult<CreatedClient>> CreateAsync(ClientInput input, CancellationToken cancellationToken = default)
    {
        var errors = Validate(input.ClientId, input.RedirectUris, input.PostLogoutRedirectUris);
        if (errors.Count > 0)
            return AdminResult<CreatedClient>.Failure(errors);

        var clientId = input.ClientId.Trim();
        var secret = input.Type is ClientType.Confidential ? GenerateSecret() : null;

        var descriptor = new OpenIddictApplicationDescriptor
        {
            ClientId = clientId,
            ClientSecret = secret,
            ClientType = input.Type is ClientType.Confidential ? ClientTypes.Confidential : ClientTypes.Public,
            // No consent screen yet: these are first-party apps, so consent is implied.
            ConsentType = ConsentTypes.Implicit,
            DisplayName = input.DisplayName.Trim(),
        };
        Apply(descriptor, input.RedirectUris, input.PostLogoutRedirectUris, input.ApiScopes);

        try
        {
            var application = await applications.CreateAsync(descriptor, cancellationToken);
            var id = await applications.GetIdAsync(application, cancellationToken) ?? string.Empty;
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

        var errors = Validate(descriptor.ClientId, update.RedirectUris, update.PostLogoutRedirectUris);
        if (errors.Count > 0)
            return AdminResult.Failure(errors);

        // The descriptor still carries the stored (hashed) secret, so OpenIddict keeps it unchanged.
        descriptor.DisplayName = update.DisplayName.Trim();
        Apply(descriptor, update.RedirectUris, update.PostLogoutRedirectUris, update.ApiScopes);

        try
        {
            await applications.UpdateAsync(application, descriptor, cancellationToken);
            return AdminResult.Success();
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult.Failure(MessagesOf(exception));
        }
    }

    internal static List<string> Validate(
        string? clientId,
        IReadOnlyCollection<string> redirectUris,
        IReadOnlyCollection<string> postLogoutRedirectUris)
    {
        var errors = new List<string>();

        if (string.IsNullOrWhiteSpace(clientId))
            errors.Add("A client id is required.");

        if (redirectUris.Count == 0)
            errors.Add("At least one redirect URI is required.");

        foreach (var uri in redirectUris.Concat(postLogoutRedirectUris))
        {
            // On Linux and macOS, .NET reads "/callback" as an absolute file:///callback URI, hence the IsFile check.
            if (!Uri.TryCreate(uri, UriKind.Absolute, out var parsed) || parsed.IsFile)
                errors.Add($"'{uri}' is not an absolute URI.");
        }

        return errors;
    }

    private static void Apply(
        OpenIddictApplicationDescriptor descriptor,
        IEnumerable<string> redirectUris,
        IEnumerable<string> postLogoutRedirectUris,
        IEnumerable<string> apiScopes)
    {
        descriptor.RedirectUris.Clear();
        descriptor.RedirectUris.UnionWith(redirectUris.Select(uri => new Uri(uri, UriKind.Absolute)));

        descriptor.PostLogoutRedirectUris.Clear();
        descriptor.PostLogoutRedirectUris.UnionWith(postLogoutRedirectUris.Select(uri => new Uri(uri, UriKind.Absolute)));

        descriptor.Permissions.Clear();
        descriptor.Permissions.UnionWith(StandardPermissions);
        descriptor.Permissions.UnionWith(apiScopes.Select(scope => Permissions.Prefixes.Scope + scope));
    }

    private static IEnumerable<string> ApiScopesOf(OpenIddictApplicationDescriptor descriptor) =>
        descriptor.Permissions
            .Where(permission => permission.StartsWith(Permissions.Prefixes.Scope, StringComparison.Ordinal))
            .Select(permission => permission[Permissions.Prefixes.Scope.Length..])
            .Where(scope => scope is not (Scopes.Email or Scopes.Profile));

    private static ClientType ToClientType(string? type) =>
        type == ClientTypes.Confidential ? ClientType.Confidential : ClientType.Public;

    private static string GenerateSecret() => Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));

    private static IEnumerable<string> MessagesOf(OpenIddictExceptions.ValidationException exception) =>
        exception.Results.Select(result => result.ErrorMessage ?? "The client is not valid.");
}
