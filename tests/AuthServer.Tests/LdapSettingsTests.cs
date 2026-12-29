using System.Security.Cryptography.X509Certificates;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Hosting.Internal;
using Microsoft.Extensions.Options;

namespace AuthServer.Tests;

/// <summary>ADR-0035: what a tenant's connection to a directory may be, and that it only reaches one that the operator allows.</summary>
public sealed class LdapSettingsTests
{
    private static readonly X509Certificate2 Curve = FakeDirectory.MakeAuthority("Contoso Curve", curve: true);

    private static readonly LdapInput Server = new(
        "dc1.contoso.test", "cn=authserver,dc=contoso,dc=test", " the account's secret ", "ou=staff,dc=contoso,dc=test", LdapDirectoryType.ActiveDirectory);

    private static readonly ConnectionInput Ldap = new(ConnectionKind.Ldap, "Contoso", null, null, ["contoso.test"], Ldap: Server);

    private readonly FakeAudit _audit = new();
    private readonly FakeConnections _store = new() { Allowed = { new("contoso", "dc1.contoso.test", 636), new("contoso", "dc2.contoso.test", 3269), new("fabrikam", "dc.fabrikam.test", 636) } };

    private ConnectionService Service => _store.Service(_audit);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task A_directory_s_connection_has_a_server_an_account_and_a_base()
    {
        var created = (await Service.CreateAsync(Ldap with { Ldap = Server with { Host = " dc1.contoso.test ", BaseDn = " ou=staff,dc=contoso,dc=test " } }, Cancellation)).Value!;

        Assert.Equal(new LdapServer("dc1.contoso.test", 636, "ou=staff,dc=contoso,dc=test", LdapDirectoryType.ActiveDirectory, 5), created.Ldap);
        Assert.Equal("cn=authserver,dc=contoso,dc=test", created.ClientId);
        Assert.Null(created.Issuer);
        Assert.Empty(created.Certificates);
        // As typed: a space may be part of it.
        Assert.Equal(" the account's secret ", _store.Secret);
        Assert.Equal("ldap", AuditService.DataOf(Assert.Single(_audit.Events))["kind"]);

        // An authority can have an elliptic curve's key, which SAML's signatures don't take.
        var curve = (await Service.CreateAsync(Ldap with { Certificates = [Curve.ExportCertificatePem()] }, Cancellation)).Value!;
        Assert.Equal([Convert.ToBase64String(Curve.RawData)], curve.Certificates);
    }

    public static TheoryData<string, ConnectionInput> Mistakes => new()
    {
        { "nothing of a directory", Ldap with { Ldap = null } },
        { "no server", Ldap with { Ldap = Server with { Host = null } } },
        { "an address for a server", Ldap with { Ldap = Server with { Host = "ldaps://dc1.contoso.test" } } },
        { "a server that isn't allowed", Ldap with { Ldap = Server with { Host = "dc3.contoso.test" } } },
        { "a port that isn't allowed", Ldap with { Ldap = Server with { Port = 3269 } } },
        { "another tenant's server", Ldap with { Ldap = Server with { Host = "dc.fabrikam.test" } } },
        { "no port", Ldap with { Ldap = Server with { Port = 0 } } },
        { "no account", Ldap with { Ldap = Server with { AccountName = " " } } },
        { "no password", Ldap with { Ldap = Server with { AccountPassword = null } } },
        { "an empty password", Ldap with { Ldap = Server with { AccountPassword = "" } } },
        { "no base", Ldap with { Ldap = Server with { BaseDn = null } } },
        { "a base that isn't one", Ldap with { Ldap = Server with { BaseDn = "contoso.test" } } },
        { "a long base", Ldap with { Ldap = Server with { BaseDn = "dc=" + new string('a', 500) } } },
        { "no type", Ldap with { Ldap = Server with { DirectoryType = null } } },
        { "an unknown type", Ldap with { Ldap = Server with { DirectoryType = (LdapDirectoryType)7 } } },
        { "no wrong password", Ldap with { Ldap = Server with { MaxWrongPasswords = 0 } } },
        { "21 wrong passwords", Ldap with { Ldap = Server with { MaxWrongPasswords = 21 } } },
        { "not a certificate", Ldap with { Certificates = ["secret"] } },
        { "a second factor", Ldap with { TrustsSecondFactor = true } },
        { "a client id", Ldap with { ClientId = "app" } },
        { "a client secret", Ldap with { ClientSecret = "secret" } },
        { "an issuer", Ldap with { Issuer = "https://idp.contoso.test" } },
        { "an Entra directory", Ldap with { DirectoryId = Guid.NewGuid().ToString() } },
        { "a sign-in address", Ldap with { SignInUrl = "https://idp.contoso.test" } },
        { "a subject attribute", Ldap with { SubjectAttribute = "id" } },
        { "a generic connection's", new(ConnectionKind.Oidc, "Contoso", "app", "secret", ["contoso.test"], Issuer: "https://idp.contoso.test", Ldap: Server) },
        { "a generic connection's certificate", new(ConnectionKind.Oidc, "Contoso", "app", "secret", ["contoso.test"], Issuer: "https://idp.contoso.test", Certificates: [Curve.ExportCertificatePem()]) },
        { "a SAML connection's", new(ConnectionKind.Saml, "Contoso", null, null, ["contoso.test"], Issuer: "contoso", SignInUrl: "https://idp.contoso.test", Certificates: [FakeDirectory.Authority.ExportCertificatePem()], Ldap: Server) },
        { "a SAML connection's curve", new(ConnectionKind.Saml, "Contoso", null, null, ["contoso.test"], Issuer: "contoso", SignInUrl: "https://idp.contoso.test", Certificates: [Curve.ExportCertificatePem()]) },
    };

    [Theory]
    [MemberData(nameof(Mistakes), DisableDiscoveryEnumeration = true)]
    public async Task Whatever_is_missing_misplaced_or_not_allowed_is_refused(string what, ConnectionInput input)
    {
        var result = await Service.CreateAsync(input, Cancellation);

        Assert.True(result.Code == ConnectionService.Invalid.Code, what);
        Assert.NotEmpty(result.Errors);
        Assert.DoesNotContain(result.Errors, error => error.Contains("the account's secret", StringComparison.Ordinal));
        Assert.Empty(_store.All);
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task Its_server_changes_only_to_another_that_the_operator_allows()
    {
        var id = (await Service.CreateAsync(Ldap, Cancellation)).Value!.Id;

        foreach (var changes in new LdapChanges[] { new(Host: "dc2.contoso.test"), new(Port: 3269), new("dc.fabrikam.test"), new("169.254.169.254", 80) })
            Assert.Equal(ConnectionService.Invalid.Code, (await Service.UpdateAsync(id, new ConnectionChanges(Ldap: changes), Cancellation)).Code);
        Assert.Equal("dc1.contoso.test", _store.All.Single().Host);

        var moved = await Service.UpdateAsync(id, new ConnectionChanges(Ldap: new LdapChanges("dc2.contoso.test", 3269, "cn=other", "another secret", 3)), Cancellation);

        Assert.Equal(new LdapServer("dc2.contoso.test", 3269, "ou=staff,dc=contoso,dc=test", LdapDirectoryType.ActiveDirectory, 3), moved.Value!.Ldap);
        Assert.Equal(("cn=other", "another secret"), (moved.Value.ClientId, _store.Secret));
        Assert.Equal(
            new Dictionary<string, string> { ["fields"] = "server account_name account_password max_wrong_passwords", ["max_wrong_passwords"] = "3" },
            AuditService.DataOf(_audit.Events[^1]));
    }

    // The next sign-in sends the stored one there (ADR-0036).
    [Fact]
    public async Task Where_the_account_s_password_goes_changes_only_with_that_password()
    {
        _store.Allowed.Add(new AllowedDirectory("contoso", "dc1.contoso.test", 3269));
        _store.Allowed.Add(new AllowedDirectory("contoso", "dc2.contoso.test", 636));
        var kept = Curve.ExportCertificatePem();
        var other = FakeDirectory.Authority.ExportCertificatePem();
        var id = (await Service.CreateAsync(Ldap with { Certificates = [kept] }, Cancellation)).Value!.Id;
        var before = _store.All.Single().ToDetails();

        foreach (var changes in new ConnectionChanges[]
        {
            new(Ldap: new LdapChanges(Host: "dc2.contoso.test")), new(Ldap: new LdapChanges(Port: 3269)), new(Certificates: [other]),
            new(Certificates: [kept, other]), new(Certificates: []), new("Renamed", Ldap: new LdapChanges(Port: 3269, AccountName: "cn=other")),
        })
        {
            var refused = await Service.UpdateAsync(id, changes, Cancellation);

            Assert.Equal(ConnectionService.Invalid.Code, refused.Code);
            Assert.Contains("'accountPassword'", refused.Errors[^1]);
            Assert.Equivalent(before, _store.All.Single().ToDetails(), strict: true);
        }

        // The same again isn't a change, nor is the host in capitals. The rest never needs it.
        var renamed = await Service.UpdateAsync(id, new ConnectionChanges(
            "Renamed", Domains: ["fabrikam.test"], Required: true, Enabled: false, Certificates: [kept],
            Ldap: new LdapChanges("DC1.contoso.test", 636, "cn=other", MaxWrongPasswords: 3)), Cancellation);
        Assert.True(renamed.Succeeded);
        Assert.Equal(("dc1.contoso.test", " the account's secret "), (renamed.Value!.Ldap!.Host, _store.Secret));

        foreach (var changes in new ConnectionChanges[]
        {
            new(Ldap: new LdapChanges("dc2.contoso.test", AccountPassword: "typed")), new(Certificates: [other], Ldap: new LdapChanges(AccountPassword: "typed")),
        })
            Assert.True((await Service.UpdateAsync(id, changes, Cancellation)).Succeeded);
    }

    [Fact]
    public async Task One_that_the_operator_no_longer_allows_can_still_be_turned_off()
    {
        var id = (await Service.CreateAsync(Ldap, Cancellation)).Value!.Id;
        _store.Allowed.Clear();

        var result = await Service.UpdateAsync(
            id, new ConnectionChanges(Enabled: false, Ldap: new LdapChanges("dc1.contoso.test", 636, "cn=authserver,dc=contoso,dc=test")), Cancellation);

        Assert.True(result.Succeeded);
        Assert.False(result.Value!.Enabled);
    }

    [Fact]
    public async Task A_change_stays_within_the_connection_s_kind()
    {
        var ldap = (await Service.CreateAsync(Ldap with { Certificates = [Curve.ExportCertificatePem()] }, Cancellation)).Value!.Id;
        var oidc = (await Service.CreateAsync(new(ConnectionKind.Oidc, "Fabrikam", "app", "secret", ["fabrikam.test"], Issuer: "https://idp.fabrikam.test"), Cancellation)).Value!.Id;

        foreach (var changes in new ConnectionChanges[]
        {
            new(ClientId: "app"), new(ClientSecret: "secret"), new(SignInUrl: "https://idp.contoso.test"), new(TrustsSecondFactor: true),
            new(Ldap: new LdapChanges(AccountName: "")), new(Ldap: new LdapChanges(AccountPassword: "")), new(Ldap: new LdapChanges(MaxWrongPasswords: 21)),
        })
            Assert.Equal(ConnectionService.Invalid.Code, (await Service.UpdateAsync(ldap, changes, Cancellation)).Code);
        Assert.Equal(ConnectionService.Invalid.Code, (await Service.UpdateAsync(oidc, new(Ldap: new LdapChanges("dc1.contoso.test")), Cancellation)).Code);
        Assert.Equal(ConnectionService.NotFound.Code, (await Service.UpdateAsync(Guid.NewGuid(), new(Name: "Other"), Cancellation)).Code);

        // None: back to the authorities that the system trusts.
        var trusted = await Service.UpdateAsync(
            ldap, new ConnectionChanges(Certificates: [], TrustsSecondFactor: false, Ldap: new LdapChanges(AccountPassword: "secret")), Cancellation);
        Assert.Empty(trusted.Value!.Certificates);
        Assert.Null(_store.All.Single(connection => connection.Id == ldap).Certificates);
    }

    [Fact]
    public void An_account_s_password_never_shows_in_a_record_s_text()
    {
        Assert.DoesNotContain("secret", Server.ToString());
        Assert.DoesNotContain("secret", Ldap.ToString());
        Assert.DoesNotContain("secret", new LdapChanges(AccountPassword: "secret").ToString());
        Assert.DoesNotContain("hidden", new ConnectionWithSecret(new Connection().ToDetails(), "hidden").ToString());
        Assert.DoesNotContain("secret", new ConnectionChanges(Ldap: new LdapChanges(AccountPassword: "secret")).ToString());
    }

    [Fact]
    public void The_operator_s_list_is_read_at_startup()
    {
        var settings = SettingsWith(("contoso", "dc1.contoso.test", null), ("contoso", "10.0.0.4", "3269"));

        Assert.Equal([new("contoso", "dc1.contoso.test", 636), new("contoso", "10.0.0.4", 3269)], settings.Allowed);
        Assert.Empty(SettingsWith().Allowed);
    }

    [Theory]
    [InlineData(null, "dc1.contoso.test", "636")]
    [InlineData("Contoso Ltd", "dc1.contoso.test", "636")]
    [InlineData("contoso", null, "636")]
    [InlineData("contoso", "ldaps://dc1.contoso.test", "636")]
    [InlineData("contoso", "dc1.contoso.test:636", null)]
    [InlineData("contoso", "*.contoso.test", null)]
    [InlineData("contoso", "dc1.contoso.test", "0")]
    [InlineData("contoso", "dc1.contoso.test", "65536")]
    public void A_mistake_in_the_operator_s_list_stops_the_server_at_startup(string? tenant, string? host, string? port)
    {
        var refused = Assert.Throws<InvalidOperationException>(() => SettingsWith(("contoso", "dc1.contoso.test", null), (tenant, host, port)));

        // Which one it is.
        Assert.StartsWith("AuthServer:Connections:Directories:1 needs", refused.Message);
    }

    private static LdapSettings SettingsWith(params (string? Tenant, string? Host, string? Port)[] directories)
    {
        var values = new Dictionary<string, string?> { ["Credentials:Mode"] = "Ephemeral", ["PublicOrigin"] = "https://id.example.com" };
        foreach (var (index, (tenant, host, port)) in directories.Index())
        {
            var prefix = $"Connections:Directories:{index}:";
            foreach (var (name, value) in new[] { ("Tenant", tenant), ("Host", host), ("Port", port) })
            {
                if (value is not null)
                    values[prefix + name] = value;
            }
        }

        var services = new ServiceCollection();
        services.AddSingleton<IHostEnvironment>(new HostingEnvironment { EnvironmentName = "Testing" });
        services.AddAuthServer(new ConfigurationBuilder().AddInMemoryCollection(values).Build());
        using var provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IOptions<LdapSettings>>().Value;
    }
}
