namespace AuthServer.Core.Tenancy;

public sealed record TenantInput(string Slug, string DisplayName, SignUpMode SignUp);

public sealed record TenantUpdate(string DisplayName, SignUpMode SignUp, TenantStatus Status);

/// <param name="Next">The cursor for the next page; null on the last one.</param>
public sealed record TenantPage(IReadOnlyList<Tenant> Items, Guid? Next);
