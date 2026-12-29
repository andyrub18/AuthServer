using System.Globalization;
using AuthServer.Core.Connections;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>
/// When a connection's certificates end, for the console. AuthServer takes a SAML provider's past that date (ADR-0034), but the provider
/// replaces its own around it, and its users can't sign in until the new one is here. A directory's authority counts no longer (ADR-0035).
/// </summary>
internal static class ConnectionCertificates
{
    private static readonly TimeSpan Notice = TimeSpan.FromDays(30);

    /// <summary>The day the last of the connection's certificates ends, when that's within 30 days or past; else null.</summary>
    public static string? EndingSoon(ConnectionDetails connection, DateTimeOffset now)
    {
        ArgumentNullException.ThrowIfNull(connection);
        return connection.Certificates.Count > 0 && connection.Certificates.Max(data => ProviderCertificate.From(data).EndsAt) is var last && last - now < Notice
            ? Day(last)
            : null;
    }

    public static string Day(DateTimeOffset at) => at.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
}
