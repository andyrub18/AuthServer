namespace AuthServer.Core.ApiScopes;

/// <param name="Resources">The audiences put in access tokens that carry this scope. Defaults to the scope name.</param>
public sealed record ScopeInput(string Name, string? DisplayName, string? Description, IReadOnlyCollection<string> Resources);

/// <summary>What can change after creation. The name is fixed, because client permissions refer to it.</summary>
public sealed record ScopeUpdate(string? DisplayName, string? Description, IReadOnlyCollection<string> Resources);

public sealed record ScopeSummary(string Id, string Name, string? DisplayName, string? Description);

public sealed record ScopeDetails(string Id, string Name, string? DisplayName, string? Description, IReadOnlyList<string> Resources);
