namespace AuthServer.Core.Clients;

/// <summary>
/// The admin API's scopes (ADR-0004). Only service clients hold them, and only the client credentials grant issues them:
/// a user's sign-in never carries an admin scope.
/// </summary>
public static class AdminScopes
{
    /// <summary>The prefix every admin scope has. API scopes can't use it.</summary>
    public const string Prefix = "admin.";

    /// <summary>Read users and their sessions.</summary>
    public const string UsersRead = "admin.users.read";

    /// <summary>Create, disable and enable users, end their sessions, and send them links. Includes <see cref="UsersRead"/>.</summary>
    public const string UsersManage = "admin.users.manage";

    /// <summary>Read the tenant's audit events (ADR-0006).</summary>
    public const string AuditRead = "admin.audit.read";

    /// <summary>
    /// Read, create, change and delete the tenant's clients and API scopes, and replace clients' secrets (ADR-0007). It never reaches
    /// a client that holds an admin scope, and never grants one.
    /// </summary>
    public const string ClientsManage = "admin.clients.manage";

    /// <summary>Read, create and change tenants, creating each one's first administrator. Only in the operators' tenant (ADR-0007).</summary>
    public const string TenantsManage = "admin.tenants.manage";

    /// <summary>Read and change the tenant's own languages, branding and email templates (ADR-0016).</summary>
    public const string TenantManage = "admin.tenant.manage";

    /// <summary>
    /// Read, create, change and delete the tenant's connections to its identity providers (ADR-0030). Whoever holds it can have a
    /// provider of theirs sign in as any user of the tenant but its administrators.
    /// </summary>
    public const string ConnectionsManage = "admin.connections.manage";

    /// <summary>
    /// Create, read, change and erase the tenant's users through SCIM 2.0 (ADR-0032): what a customer's directory holds. It opens nothing
    /// of the admin API. Its holder's token requests get it without asking, since a directory can't always name a scope.
    /// </summary>
    public const string ScimManage = "admin.scim.manage";

    /// <summary>The audience of access tokens for the admin API.</summary>
    public const string Audience = "authserver-admin";

    public static IReadOnlyList<string> All { get; } =
        [UsersRead, UsersManage, AuditRead, ClientsManage, TenantsManage, TenantManage, ConnectionsManage, ScimManage];

    /// <summary>Whether <paramref name="scope"/> is in the admin API's reserved namespace, whether it exists or not.</summary>
    public static bool IsReserved(string scope) => scope.StartsWith(Prefix, StringComparison.Ordinal);
}
