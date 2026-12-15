using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.ApiScopes;

/// <summary>Creates and edits API scopes: what an access token lets a client do, and for which API.</summary>
public sealed class ScopeService(IOpenIddictScopeManager scopes, IOpenIddictApplicationManager applications, AuditService audit)
{
    public static readonly AdminError NotFound = new("api_scope.not_found", "No API scope has this id in this tenant.");
    public static readonly AdminError NameTaken = new("api_scope.name_taken", "An API scope with this name already exists.");
    public static readonly AdminError InUse = new("api_scope.in_use", "Clients are allowed this scope: remove it from them first.");

    // Standard OpenID Connect scopes are built into the server and can't be redefined.
    internal static readonly HashSet<string> ReservedNames =
    [
        Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.OfflineAccess, Scopes.Phone, Scopes.Address, Scopes.Roles,
    ];

    // Only the admin API's own scopes put its audience into a token.
    private const string ReservedAudience = $"The API '{AdminScopes.Audience}' is the admin API: an API scope can't name it.";

    public async Task<IReadOnlyList<ScopeSummary>> ListAsync(CancellationToken cancellationToken = default)
    {
        var result = new List<ScopeSummary>();

        await foreach (var scope in scopes.ListAsync(count: null, offset: null, cancellationToken))
        {
            result.Add(new ScopeSummary(
                await scopes.GetIdAsync(scope, cancellationToken) ?? string.Empty,
                await scopes.GetNameAsync(scope, cancellationToken) ?? string.Empty,
                await scopes.GetDisplayNameAsync(scope, cancellationToken),
                await scopes.GetDescriptionAsync(scope, cancellationToken)));
        }

        return [.. result.OrderBy(scope => scope.Name, StringComparer.Ordinal)];
    }

    /// <summary>Every API scope of the tenant, with its resources, by name.</summary>
    public async Task<IReadOnlyList<ScopeDetails>> ListDetailsAsync(CancellationToken cancellationToken = default)
    {
        var result = new List<ScopeDetails>();

        await foreach (var scope in scopes.ListAsync(count: null, offset: null, cancellationToken))
        {
            var descriptor = new OpenIddictScopeDescriptor();
            await scopes.PopulateAsync(descriptor, scope, cancellationToken);
            result.Add(Details(await scopes.GetIdAsync(scope, cancellationToken) ?? string.Empty, descriptor));
        }

        return [.. result.OrderBy(scope => scope.Name, StringComparer.Ordinal)];
    }

    public async Task<ScopeDetails?> FindAsync(string id, CancellationToken cancellationToken = default)
    {
        var scope = await scopes.FindByIdAsync(id, cancellationToken);
        if (scope is null)
            return null;

        var descriptor = new OpenIddictScopeDescriptor();
        await scopes.PopulateAsync(descriptor, scope, cancellationToken);
        return Details(id, descriptor);
    }

    /// <summary>The client ids of the tenant's clients allowed the scope <paramref name="name"/>, in order.</summary>
    public async Task<IReadOnlyList<string>> ClientsAllowedAsync(string name, CancellationToken cancellationToken = default)
    {
        var clientIds = new List<string>();

        await foreach (var application in applications.ListAsync(count: null, offset: null, cancellationToken))
        {
            if (await applications.HasPermissionAsync(application, Permissions.Prefixes.Scope + name, cancellationToken))
                clientIds.Add(await applications.GetClientIdAsync(application, cancellationToken) ?? string.Empty);
        }

        return [.. clientIds.Order(StringComparer.Ordinal)];
    }

    /// <summary>
    /// Deletes an API scope that no client is allowed (<see cref="InUse"/> otherwise): deleting it from under a client would change
    /// clients the caller didn't name (ADR-0007).
    /// </summary>
    public async Task<AdminResult> DeleteAsync(string id, CancellationToken cancellationToken = default)
    {
        var scope = await scopes.FindByIdAsync(id, cancellationToken);
        if (scope is null)
            return AdminResult.Failure(NotFound);

        var name = await scopes.GetNameAsync(scope, cancellationToken) ?? string.Empty;
        if ((await ClientsAllowedAsync(name, cancellationToken)).Count > 0)
            return AdminResult.Failure(InUse);

        await scopes.DeleteAsync(scope, cancellationToken);
        await audit.RecordAsync(new AuditRecord(AuditActions.ApiScopeDeleted, AuditSubject.ApiScope(name)));
        return AdminResult.Success();
    }

    public async Task<AdminResult<string>> CreateAsync(ScopeInput input, CancellationToken cancellationToken = default)
    {
        var name = input.Name.Trim();

        if (NameError(name, input.Resources) is { } error)
            return AdminResult<string>.Failure(error);

        if (await scopes.FindByNameAsync(name, cancellationToken) is not null)
            return AdminResult<string>.Failure(NameTaken);

        var descriptor = new OpenIddictScopeDescriptor
        {
            Name = name,
            DisplayName = input.DisplayName?.Trim(),
            Description = input.Description?.Trim(),
        };
        descriptor.Resources.UnionWith(input.Resources.Count > 0 ? input.Resources : [name]);

        try
        {
            var scope = await scopes.CreateAsync(descriptor, cancellationToken);
            await audit.RecordAsync(new AuditRecord(AuditActions.ApiScopeCreated, AuditSubject.ApiScope(name)));
            return AdminResult<string>.Success(await scopes.GetIdAsync(scope, cancellationToken) ?? string.Empty);
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult<string>.Failure(exception.Results.Select(result => result.ErrorMessage ?? "The scope is not valid."));
        }
    }

    public async Task<AdminResult> UpdateAsync(string id, ScopeUpdate update, CancellationToken cancellationToken = default)
    {
        if (update.Resources.Contains(AdminScopes.Audience, StringComparer.Ordinal))
            return AdminResult.Failure(ReservedAudience);

        var scope = await scopes.FindByIdAsync(id, cancellationToken);
        if (scope is null)
            return AdminResult.Failure(NotFound);

        var descriptor = new OpenIddictScopeDescriptor();
        await scopes.PopulateAsync(descriptor, scope, cancellationToken);

        descriptor.DisplayName = update.DisplayName?.Trim();
        descriptor.Description = update.Description?.Trim();
        descriptor.Resources.Clear();
        descriptor.Resources.UnionWith(update.Resources.Count > 0 ? update.Resources : [descriptor.Name!]);

        try
        {
            await scopes.UpdateAsync(scope, descriptor, cancellationToken);
            await audit.RecordAsync(new AuditRecord(AuditActions.ApiScopeUpdated, AuditSubject.ApiScope(descriptor.Name!)));
            return AdminResult.Success();
        }
        catch (OpenIddictExceptions.ValidationException exception)
        {
            return AdminResult.Failure(exception.Results.Select(result => result.ErrorMessage ?? "The scope is not valid."));
        }
    }

    /// <summary>What's wrong with a new scope's (trimmed) name and its resources, before anything is stored; null when nothing is.</summary>
    internal static string? NameError(string name, IReadOnlyCollection<string> resources)
    {
        if (string.IsNullOrEmpty(name))
            return "A scope name is required.";

        if (ReservedNames.Contains(name))
            return $"'{name}' is a standard OpenID Connect scope and is already built in.";

        if (AdminScopes.IsReserved(name))
            return $"Scope names starting with '{AdminScopes.Prefix}' are reserved for the admin API.";

        // A scope with no resources names its own API: the same reserved name.
        if (name == AdminScopes.Audience || resources.Contains(AdminScopes.Audience, StringComparer.Ordinal))
            return ReservedAudience;

        return null;
    }

    private static ScopeDetails Details(string id, OpenIddictScopeDescriptor descriptor) =>
        new(id, descriptor.Name ?? string.Empty, descriptor.DisplayName, descriptor.Description, [.. descriptor.Resources.Order()]);
}
