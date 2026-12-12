namespace AuthServer.Core.Tenancy;

public sealed record TenantInput(string Slug, string DisplayName, SignUpMode SignUp);

public sealed record TenantUpdate(string DisplayName, SignUpMode SignUp, TenantStatus Status);
