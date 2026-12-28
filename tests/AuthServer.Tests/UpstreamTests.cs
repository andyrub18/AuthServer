using System.Net;
using System.Net.Sockets;
using System.Security.Claims;
using System.Text.Json;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;

namespace AuthServer.Tests;

/// <summary>ADR-0030: what each kind of provider's claims say of a person, and which addresses the server may call.</summary>
public sealed class UpstreamTests
{
    private const string Email = "ada@contoso.test";

    [Fact]
    public void Entra_s_directory_answers_for_its_addresses_unless_it_says_that_the_domain_is_not_its_own()
    {
        Assert.Equal(Email, TrustedEmail(ConnectionKind.Entra, ("oid", "1"), ("email", Email)));
        Assert.Equal(Email, TrustedEmail(ConnectionKind.Entra, ("oid", "1"), ("email", Email), ("xms_edov", "true")));
        Assert.Equal(Email, TrustedEmail(ConnectionKind.Entra, ("oid", "1"), ("email", Email), ("xms_edov", "1")));
        foreach (var word in new[] { "false", "0", "", "perhaps" })
            Assert.Null(TrustedEmail(ConnectionKind.Entra, ("oid", "1"), ("email", Email), ("xms_edov", word)));
        // A user name isn't an address, however much it looks like one.
        Assert.Null(TrustedEmail(ConnectionKind.Entra, ("oid", "1"), ("preferred_username", Email), ("upn", Email)));
    }

    [Fact]
    public void Google_answers_for_an_address_through_its_Workspace_alone()
    {
        Assert.Equal(Email, TrustedEmail(ConnectionKind.Google, ("sub", "1"), ("email", Email), ("email_verified", "true"), ("hd", "contoso.test")));
        Assert.Null(TrustedEmail(ConnectionKind.Google, ("sub", "1"), ("email", Email), ("email_verified", "true")));
        Assert.Null(TrustedEmail(ConnectionKind.Google, ("sub", "1"), ("email", Email), ("email_verified", "true"), ("hd", "evil.test")));
        Assert.Null(TrustedEmail(ConnectionKind.Google, ("sub", "1"), ("email", Email), ("hd", "contoso.test")));
        Assert.Null(TrustedEmail(ConnectionKind.Google, ("sub", "1"), ("email", Email), ("email_verified", "false"), ("hd", "contoso.test")));
    }

    [Fact]
    public void Another_provider_says_that_an_address_is_verified_or_it_does_not_count()
    {
        Assert.Equal(Email, TrustedEmail(ConnectionKind.Oidc, ("sub", "1"), ("email", Email), ("email_verified", "true")));
        Assert.Null(TrustedEmail(ConnectionKind.Oidc, ("sub", "1"), ("email", Email)));
        Assert.Null(TrustedEmail(ConnectionKind.Oidc, ("sub", "1"), ("email", Email), ("email_verified", "false")));
        // Said twice, it says nothing.
        Assert.Null(TrustedEmail(ConnectionKind.Oidc, ("sub", "1"), ("email", Email), ("email_verified", "true"), ("email_verified", "false")));
        Assert.Null(TrustedEmail(ConnectionKind.Oidc, ("sub", "1"), ("email", Email), ("email", "eve@contoso.test"), ("email_verified", "true")));
    }

    [Theory]
    [InlineData("ada@evil.test")]
    [InlineData("ada@sub.contoso.test")]
    [InlineData("ada@evil.test@contoso.test")]
    // A dotless i, which upper case makes an I; a full-width letter; a space.
    [InlineData("adm\u0131n@contoso.test")]
    [InlineData("\uFF41da@contoso.test")]
    [InlineData("ada @contoso.test")]
    public void An_address_of_another_domain_or_with_look_alike_letters_does_not_count(string email) =>
        Assert.Null(TrustedEmail(ConnectionKind.Oidc, ("sub", "1"), ("email", email), ("email_verified", "true")));

    [Fact]
    public void The_address_and_the_word_that_vouches_for_it_come_from_the_same_place()
    {
        Assert.Equal(Email, Read(ConnectionKind.Oidc, new { sub = "1", email = Email, email_verified = true }, ("sub", "1"))!.Identity.TrustedEmail);
        Assert.Equal(Email, Read(ConnectionKind.Oidc, new { sub = "1", email = Email, email_verified = "true" }, ("sub", "1"))!.Identity.TrustedEmail);
        Assert.Null(Read(ConnectionKind.Oidc, new { sub = "1", email = "eve@contoso.test", email_verified = true }, ("sub", "1"), ("email", Email))!.Identity.TrustedEmail);
        Assert.Null(Read(ConnectionKind.Oidc, new { sub = "1", email = Email }, ("sub", "1"), ("email_verified", "true"))!.Identity.TrustedEmail);
    }

    [Theory]
    [InlineData(ConnectionKind.Entra, "oid")]
    [InlineData(ConnectionKind.Google, "sub")]
    [InlineData(ConnectionKind.Oidc, "sub")]
    public void An_answer_without_an_id_for_the_person_names_nobody(ConnectionKind kind, string claim)
    {
        Assert.Equal("the id", Read(kind, null, (claim, "the id"))!.Identity.Subject);
        Assert.Null(Read(kind, null, (claim == "oid" ? "sub" : "oid", "another id"), ("email", Email)));
        Assert.Null(Read(kind, null, (claim, " ")));
        Assert.Null(Read(kind, null, (claim, "a\0b")));
        Assert.Null(Read(kind, null, (claim, new string('a', 256))));
        Assert.Null(Read(kind, null, (claim, "one"), (claim, "two")));
    }

    [Theory]
    [InlineData("Ada", "Lovelace", "Somebody Else", "Ada", "Lovelace")]
    [InlineData(null, null, "Augusta Ada King", "Augusta Ada", "King")]
    [InlineData(null, null, "Ada", "Ada", null)]
    [InlineData(null, null, null, null, null)]
    public void Names_come_from_their_own_claims_else_from_the_full_name(string? given, string? family, string? full, string? first, string? last)
    {
        var claims = new[] { ("sub", "1"), ("given_name", given), ("family_name", family), ("name", full) }.Where(claim => claim.Item2 is not null).ToArray();

        var identity = Read(ConnectionKind.Oidc, null, claims!)!.Identity;

        Assert.Equal((first, last), (identity.FirstName, identity.LastName));
    }

    [Fact]
    public void A_second_factor_is_the_mfa_among_the_provider_s_methods()
    {
        Assert.True(Read(ConnectionKind.Entra, null, ("oid", "1"), ("amr", "pwd"), ("amr", "mfa"))!.SecondFactor);
        Assert.False(Read(ConnectionKind.Entra, null, ("oid", "1"), ("amr", "pwd"), ("amr", "otp"))!.SecondFactor);
        Assert.False(Read(ConnectionKind.Oidc, new { sub = "1", amr = new[] { "mfa" } }, ("sub", "1"))!.SecondFactor);
    }

    [Theory]
    [InlineData("8.8.8.8", true)]
    [InlineData("1.1.1.1", true)]
    [InlineData("172.32.0.1", true)]
    [InlineData("100.128.0.1", true)]
    [InlineData("2606:4700::1111", true)]
    [InlineData("::ffff:8.8.8.8", true)]
    [InlineData("64:ff9b::808:808", true)]
    [InlineData("0.0.0.0", false)]
    [InlineData("10.1.2.3", false)]
    [InlineData("100.64.0.1", false)]
    [InlineData("127.0.0.1", false)]
    [InlineData("127.9.9.9", false)]
    [InlineData("169.254.169.254", false)]
    [InlineData("172.16.0.1", false)]
    [InlineData("172.31.255.255", false)]
    [InlineData("192.168.1.1", false)]
    [InlineData("198.18.0.1", false)]
    [InlineData("224.0.0.1", false)]
    [InlineData("255.255.255.255", false)]
    [InlineData("::", false)]
    [InlineData("::1", false)]
    [InlineData("::ffff:10.0.0.1", false)]
    [InlineData("::ffff:169.254.169.254", false)]
    [InlineData("64:ff9b::a00:1", false)]
    [InlineData("64:ff9b:1::1", false)]
    [InlineData("fc00::1", false)]
    [InlineData("fd12:3456::1", false)]
    [InlineData("fe80::1", false)]
    [InlineData("fec0::1", false)]
    [InlineData("ff02::1", false)]
    [InlineData("2001:db8::1", false)]
    // 6to4 and Teredo hold an IPv4 address.
    [InlineData("2002:a00:1::1", false)]
    [InlineData("2001:0:a00:1::1", false)]
    public void Only_an_address_that_anyone_could_call_is_public(string address, bool isPublic) =>
        Assert.Equal(isPublic, PublicNetwork.Contains(IPAddress.Parse(address)));

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("localhost")]
    [InlineData("[::ffff:127.0.0.1]")]
    public async Task A_private_address_is_never_connected_to(string host)
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        using var backchannel = new UpstreamBackchannel(PublicNetwork.CreateHandler(allowPrivate: false));

        await Assert.ThrowsAsync<PrivateAddressException>(async () => await Unwrapped(
            () => backchannel.Client.GetAsync($"https://{host}:{((IPEndPoint)listener.LocalEndpoint).Port}/", TestContext.Current.CancellationToken)));

        Assert.False(listener.Pending());
    }

    [Fact]
    public async Task A_provider_is_never_called_without_TLS()
    {
        using var backchannel = new UpstreamBackchannel(PublicNetwork.CreateHandler(allowPrivate: true));

        await Assert.ThrowsAsync<NotHttpsException>(() => backchannel.Client.GetAsync("http://idp.example.test/", TestContext.Current.CancellationToken));
    }

    // The library may wrap what the connection threw.
    private static async Task Unwrapped(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (HttpRequestException exception) when (exception.GetBaseException() is PrivateAddressException inner)
        {
            throw inner;
        }
    }

    private static string? TrustedEmail(ConnectionKind kind, params (string Type, string Value)[] claims) => Read(kind, null, claims)!.Identity.TrustedEmail;

    private static UpstreamAnswer? Read(ConnectionKind kind, object? userInfo, params (string Type, string Value)[] claims) => UpstreamClaims.Read(
        new ConnectionDetails(Guid.NewGuid(), kind, "Contoso", "https://idp.example.test", "app", ["contoso.test"], false, false, false, true, default, default),
        claims.Select(claim => new Claim(claim.Type, claim.Value)),
        userInfo is null ? null : JsonSerializer.SerializeToElement(userInfo));
}
