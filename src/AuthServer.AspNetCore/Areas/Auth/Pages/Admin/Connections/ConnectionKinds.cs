using AuthServer.Core.Connections;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>What each kind of provider is called, for the console.</summary>
internal static class ConnectionKinds
{
    public static string Describe(ConnectionKind kind) => kind switch
    {
        ConnectionKind.Entra => "Microsoft Entra ID",
        ConnectionKind.Google => "Google Workspace",
        ConnectionKind.Oidc => "OpenID Connect (other)",
        ConnectionKind.Saml => "SAML 2.0",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };
}
