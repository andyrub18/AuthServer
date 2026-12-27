using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.Identity;

/// <summary>
/// Where passkeys belong (ADR-0026): a domain, WebAuthn's "relying party id", and the one origin browsers must report. Both come from
/// <see cref="AuthServerOptions.PublicOrigin"/>, never from the request's <c>Host</c>, but in Development without that setting.
/// </summary>
/// <param name="Domain">Such as <c>id.example.com</c>, or a parent domain the configuration names.</param>
/// <param name="Origin">Such as <c>https://id.example.com</c>, as browsers write it: ASCII, and no default port.</param>
internal sealed record PasskeyDomain(string Domain, string Origin)
{
    /// <summary>Null when the server is reached through an IP address, which no passkey can belong to: passkeys are off.</summary>
    public static PasskeyDomain? For(AuthServerOptions options, HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(request);

        var origin = options.PublicOrigin ?? new Uri($"{request.Scheme}://{request.Host.ToUriComponent()}");
        if (origin.HostNameType is not UriHostNameType.Dns)
            return null;

        return new PasskeyDomain(
            Ascii(options.Passkeys.Domain) ?? origin.IdnHost,
            $"{origin.Scheme}://{origin.IdnHost}{(origin.IsDefaultPort ? string.Empty : $":{origin.Port}")}");
    }

    /// <summary>
    /// Whether the configured domain is the public origin's host or a parent of it, which browsers require. A parent has a dot in it:
    /// no browser takes <c>com</c>. They refuse shared suffixes such as <c>co.uk</c> too, which this can't tell.
    /// </summary>
    public static bool IsAllowed(AuthServerOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrEmpty(options.Passkeys.Domain))
            return true;

        return options.PublicOrigin is { HostNameType: UriHostNameType.Dns } origin
            && Ascii(options.Passkeys.Domain) is { } domain
            && (domain == origin.IdnHost || (domain.Contains('.', StringComparison.Ordinal) && origin.IdnHost.EndsWith("." + domain, StringComparison.Ordinal)));
    }

    // Lower case and in ASCII, as browsers compare it; null when it's not a host name alone.
    private static string? Ascii(string? domain) =>
        !string.IsNullOrEmpty(domain)
        && Uri.CheckHostName(domain) is UriHostNameType.Dns
        && Uri.TryCreate($"https://{domain}", UriKind.Absolute, out var uri)
            ? uri.IdnHost
            : null;
}
