namespace AuthServer.Core.Tenancy;

/// <param name="Theme">The name of one of the server's themes (ADR-0037), or null for none.</param>
public sealed record TenantInput(string Slug, string DisplayName, SignUpMode SignUp, string? Theme = null);

/// <param name="Theme">As stored, or the name of one of the server's themes (ADR-0037), or null for none.</param>
public sealed record TenantUpdate(string DisplayName, SignUpMode SignUp, TenantStatus Status, string? Theme);

/// <param name="Next">The cursor for the next page; null on the last one.</param>
public sealed record TenantPage(IReadOnlyList<Tenant> Items, Guid? Next);
