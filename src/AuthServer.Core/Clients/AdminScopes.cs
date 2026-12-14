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

    /// <summary>The audience of access tokens for the admin API.</summary>
    public const string Audience = "authserver-admin";

    public static IReadOnlyList<string> All { get; } = [UsersRead, UsersManage, AuditRead];

    /// <summary>Whether <paramref name="scope"/> is in the admin API's reserved namespace, whether it exists or not.</summary>
    public static bool IsReserved(string scope) => scope.StartsWith(Prefix, StringComparison.Ordinal);
}
