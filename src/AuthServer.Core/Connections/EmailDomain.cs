using System.Globalization;

namespace AuthServer.Core.Connections;

/// <summary>
/// An email address's domain, in the one form that is stored and compared: lower case, and <c>xn--</c> for a name in another script. Two
/// domains match when they are the same: a subdomain is another domain (ADR-0030).
/// </summary>
public static class EmailDomain
{
    /// <summary>DNS's own limit.</summary>
    public const int MaxLength = 253;

    private static readonly IdnMapping Idn = new() { UseStd3AsciiRules = true };

    /// <summary>The domain as stored; null when <paramref name="domain"/> isn't one.</summary>
    public static string? Normalize(string? domain)
    {
        var typed = domain?.Trim();
        if (string.IsNullOrEmpty(typed))
            return null;

        try
        {
            var ascii = Idn.GetAscii(typed).ToLowerInvariant();
            // A host name, never an IP address or a name with a trailing dot, which an address would have to repeat.
            return ascii.Length <= MaxLength && ascii[^1] != '.' && Uri.CheckHostName(ascii) == UriHostNameType.Dns ? ascii : null;
        }
        catch (ArgumentException)
        {
            return null;
        }
    }

    /// <summary>The domain of <paramref name="email"/>; null when it isn't an address with one.</summary>
    public static string? Of(string? email)
    {
        var typed = email?.Trim() ?? string.Empty;
        var at = typed.IndexOf('@', StringComparison.Ordinal);
        // One "@" exactly: an address with two would name one domain to one reader and another to the next.
        return at > 0 && at == typed.LastIndexOf('@') ? Normalize(typed[(at + 1)..]) : null;
    }
}
