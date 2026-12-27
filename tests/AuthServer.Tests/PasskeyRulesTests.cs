using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.Tests;

/// <summary>ADR-0026: the domain passkeys belong to, which comes from the configuration, and the names users give them.</summary>
public sealed class PasskeyRulesTests
{
    [Theory]
    [InlineData("https://id.example.com", null, "id.example.com", "https://id.example.com")]
    [InlineData("https://id.example.com/", "example.com", "example.com", "https://id.example.com")]
    // As browsers write an origin: lower case, ASCII, and only a port that isn't the default one. The path isn't part of it.
    [InlineData("https://ID.Example.com:443/login", null, "id.example.com", "https://id.example.com")]
    [InlineData("https://id.example.com:8443", "ID.example.com", "id.example.com", "https://id.example.com:8443")]
    [InlineData("https://idé.example.com", null, "xn--id-cja.example.com", "https://xn--id-cja.example.com")]
    [InlineData("http://localhost:5000", null, "localhost", "http://localhost:5000")]
    public void The_domain_and_the_origin_come_from_the_public_origin(string publicOrigin, string? domain, string expectedDomain, string expectedOrigin)
    {
        // Whatever host the request names.
        var found = PasskeyDomain.For(Options(publicOrigin, domain), Request("https", "evil.example"));

        Assert.Equal(new PasskeyDomain(expectedDomain, expectedOrigin), found);
    }

    [Fact]
    public void In_Development_without_a_public_origin_it_is_the_request_s() =>
        Assert.Equal(new PasskeyDomain("localhost", "https://localhost:7028"),
            PasskeyDomain.For(Options(publicOrigin: null), Request("https", "localhost:7028")));

    [Theory]
    [InlineData("https://192.0.2.7")]
    [InlineData("https://192.0.2.7:8443")]
    [InlineData("https://[2001:db8::7]")]
    public void An_IP_address_has_no_passkeys(string publicOrigin) =>
        Assert.Null(PasskeyDomain.For(Options(publicOrigin), Request("https", "id.example.com")));

    [Theory]
    [InlineData("https://id.example.com", null, true)]
    [InlineData("https://id.example.com", "", true)]
    [InlineData("https://id.example.com", "id.example.com", true)]
    [InlineData("https://id.example.com", "Example.com", true)]
    [InlineData("https://id.example.com", "other.example.com", false)]
    [InlineData("https://id.example.com", "login.id.example.com", false)]
    // Not a parent, though the text ends the same.
    [InlineData("https://id.myexample.com", "example.com", false)]
    [InlineData("https://id.example.com", "com", false)]
    [InlineData("https://id.example.com", ".example.com", false)]
    [InlineData("https://id.example.com", "https://example.com", false)]
    [InlineData("https://id.example.com", "example.com:443", false)]
    [InlineData("https://id.example.com", "example.com/", false)]
    [InlineData("https://192.0.2.7", "192.0.2.7", false)]
    [InlineData(null, "example.com", false)]
    public void Startup_fails_when_the_domain_isn_t_the_host_or_a_parent_of_it(string? publicOrigin, string? domain, bool allowed)
    {
        var values = new Dictionary<string, string?> { ["Credentials:Mode"] = "Ephemeral", ["PublicOrigin"] = publicOrigin, ["Passkeys:Domain"] = domain };

        var failure = Record.Exception(() =>
            new ServiceCollection().AddAuthServer(new ConfigurationBuilder().AddInMemoryCollection(values).Build()));

        if (allowed)
            Assert.Null(failure);
        else
            Assert.Contains("AuthServer:Passkeys:Domain must be the host", Assert.IsType<InvalidOperationException>(failure).Message);
    }

    [Theory]
    [InlineData("Work laptop", "Work laptop")]
    [InlineData("  Telefòn Ada 🌊 ", "Telefòn Ada 🌊")]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData(null, null)]
    [InlineData("two\nlines", null)]
    public void A_name_is_trimmed_and_has_something_in_it(string? name, string? kept) => Assert.Equal(kept, PasskeyService.CleanName(name));

    [Fact]
    public void A_name_has_60_characters_at_most()
    {
        Assert.NotNull(PasskeyService.CleanName(new string('a', 60) + " "));
        Assert.Null(PasskeyService.CleanName(new string('a', 61)));
    }

    private static AuthServerOptions Options(string? publicOrigin, string? domain = null) => new()
    {
        PublicOrigin = publicOrigin is null ? null : new Uri(publicOrigin),
        Passkeys = new PasskeyOptions { Domain = domain },
    };

    private static HttpRequest Request(string scheme, string host)
    {
        var request = new DefaultHttpContext().Request;
        (request.Scheme, request.Host) = (scheme, HostString.FromUriComponent(host));
        return request;
    }
}
