namespace AuthServer.AspNetCore;

/// <summary>
/// Names the server registers. They are all prefixed and explicit: the server never relies on, or changes,
/// the host app's default authentication scheme, so it can run inside another app.
/// </summary>
public static class AuthServerDefaults
{
    /// <summary>The cookie scheme for a user's sign-in session with the server.</summary>
    public const string AuthenticationScheme = "AuthServer.Session";

    /// <summary>
    /// The cookie scheme that holds a sign-in between the password and the second factor, for 5 minutes (ADR-0021). Only the
    /// second step's pages read it: it opens nothing else. Never Identity's own two-factor schemes, which are a host app's.
    /// </summary>
    public const string TwoFactorScheme = "AuthServer.TwoFactor";

    public const string SignedInPolicy = "AuthServer.SignedIn";

    public const string AdministratorPolicy = "AuthServer.Administrator";

    /// <summary>An administrator of the system tenant: manages the other tenants.</summary>
    public const string OperatorPolicy = "AuthServer.Operator";

    /// <summary>The admin API's bearer scheme: service clients' access tokens, from the request's tenant (ADR-0004).</summary>
    public const string AdminApiAuthenticationScheme = "AuthServer.AdminApi";

    /// <summary>The admin API's read operations on users: <c>admin.users.read</c> or <c>admin.users.manage</c>.</summary>
    public const string AdminUsersReadPolicy = "AuthServer.AdminApi.UsersRead";

    /// <summary>The admin API's changes to users: <c>admin.users.manage</c>.</summary>
    public const string AdminUsersManagePolicy = "AuthServer.AdminApi.UsersManage";

    /// <summary>The admin API's audit events: <c>admin.audit.read</c> (ADR-0006).</summary>
    public const string AdminAuditReadPolicy = "AuthServer.AdminApi.AuditRead";

    /// <summary>The admin API's clients and API scopes: <c>admin.clients.manage</c> (ADR-0007).</summary>
    public const string AdminClientsManagePolicy = "AuthServer.AdminApi.ClientsManage";

    /// <summary>The admin API's tenants: <c>admin.tenants.manage</c>, in the operators' tenant only (ADR-0007).</summary>
    public const string AdminTenantsManagePolicy = "AuthServer.AdminApi.TenantsManage";

    /// <summary>The admin API's own tenant's languages, branding and email templates: <c>admin.tenant.manage</c> (ADR-0016).</summary>
    public const string AdminTenantManagePolicy = "AuthServer.AdminApi.TenantManage";

    /// <summary>The admin API's connections to identity providers: <c>admin.connections.manage</c> (ADR-0030).</summary>
    public const string AdminConnectionsManagePolicy = "AuthServer.AdminApi.ConnectionsManage";

    /// <summary>The SCIM endpoint, for a tenant's directory: <c>admin.scim.manage</c> (ADR-0032).</summary>
    public const string ScimManagePolicy = "AuthServer.AdminApi.ScimManage";

    /// <summary>The Razor Pages area holding the server's pages, and the first segment of their URLs.</summary>
    public const string Area = "Auth";

    /// <summary>
    /// On a challenge of the session's scheme, and in the sign-in page's URL: the app asked for a fresh sign-in (<c>prompt=login</c> or
    /// <c>max_age</c>).
    /// </summary>
    internal const string FreshSignIn = "fresh";

    internal const string HomePath = "/Auth";
    internal const string LoginPath = "/Auth/Account/Login";
    internal const string LoginCodePath = "/Auth/Account/LoginCode";
    internal const string ExternalLoginsPath = "/Auth/Account/ExternalLogins";
    internal const string LogoutPath = "/Auth/Account/Logout";
    internal const string AccessDeniedPath = "/Auth/Account/AccessDenied";
    internal const string ErrorPath = "/Auth/Error";
}
