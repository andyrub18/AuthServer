using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using OpenIddict.Abstractions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.Core.ApiScopes;

/// <summary>Creates and edits API scopes: what an access token lets a client do, and for which API.</summary>
public sealed class ScopeService(IOpenIddictScopeManager scopes, AuditService audit)
{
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

    public async Task<ScopeDetails?> FindAsync(string id, CancellationToken cancellationToken = default)
    {
        var scope = await scopes.FindByIdAsync(id, cancellationToken);
        if (scope is null)
            return null;

        var descriptor = new OpenIddictScopeDescriptor();
        await scopes.PopulateAsync(descriptor, scope, cancellationToken);

        return new ScopeDetails(
            id, descriptor.Name ?? string.Empty, descriptor.DisplayName, descriptor.Description, [.. descriptor.Resources.Order()]);
    }

    public async Task<AdminResult<string>> CreateAsync(ScopeInput input, CancellationToken cancellationToken = default)
    {
        var name = input.Name.Trim();

        if (string.IsNullOrEmpty(name))
            return AdminResult<string>.Failure("A scope name is required.");

        if (ReservedNames.Contains(name))
            return AdminResult<string>.Failure($"'{name}' is a standard OpenID Connect scope and is already built in.");

        if (AdminScopes.IsReserved(name))
            return AdminResult<string>.Failure($"Scope names starting with '{AdminScopes.Prefix}' are reserved for the admin API.");

        // A scope with no resources names its own API: the same reserved name.
        if (name == AdminScopes.Audience || input.Resources.Contains(AdminScopes.Audience, StringComparer.Ordinal))
            return AdminResult<string>.Failure(ReservedAudience);

        if (await scopes.FindByNameAsync(name, cancellationToken) is not null)
            return AdminResult<string>.Failure($"A scope named '{name}' already exists.");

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
            return AdminResult.Failure("The scope no longer exists.");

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
}
