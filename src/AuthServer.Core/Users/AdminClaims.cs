namespace AuthServer.Core.Users;

/// <summary>
/// The user claim that lets someone administer the server itself. Apps never see it:
/// authorization inside apps stays the apps' business.
/// </summary>
public static class AdminClaims
{
    public const string Type = "admin";

    /// <summary>Administers the whole server. Tenant administrators will get the tenant's id as the value.</summary>
    public const string Global = "global";
}
