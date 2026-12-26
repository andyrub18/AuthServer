using System.Net;
using System.Net.Sockets;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.RateLimiting;

/// <summary>A request's IP address, as the host app's forwarded-headers settings give it.</summary>
internal static class ClientIp
{
    /// <summary>IPv4 clients of a dual-stack server read as IPv4. Null when the connection has none, such as a Unix socket's.</summary>
    public static IPAddress? Of(HttpContext context) =>
        context.Connection.RemoteIpAddress is { } address
            ? address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address
            : null;

    /// <summary>
    /// What the limits count an address by (ADR-0023): an IPv4 address whole, an IPv6 one by its /64 network, which one customer
    /// usually holds whole.
    /// </summary>
    public static string? KeyOf(IPAddress? address)
    {
        if (address is null)
            return null;
        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        return address.AddressFamily == AddressFamily.InterNetworkV6
            ? $"{Convert.ToHexString(address.GetAddressBytes().AsSpan(0, 8))}/64"
            : address.ToString();
    }
}
