using System.Security.Claims;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// Claims of the server's own session cookie. They have no destination in <c>ClaimDestinations</c>, so no token carries them.
/// </summary>
internal static class AuthServerClaims
{
    /// <summary>The tenant the session was opened in. A session presented to another tenant is rejected.</summary>
    public const string TenantId = "authserver_tenant";

    /// <summary>Present on administrators of the session's tenant.</summary>
    public const string Administrator = "authserver_admin";

    public static bool IsAuthServerAdministrator(this ClaimsPrincipal principal) => principal.HasClaim(Administrator, "true");
}
