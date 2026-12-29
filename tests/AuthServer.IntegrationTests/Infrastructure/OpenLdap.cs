using System.Security.Cryptography.X509Certificates;
using System.Text;
using AuthServer.Testing;
using DotNet.Testcontainers.Builders;
using DotNet.Testcontainers.Containers;

namespace AuthServer.IntegrationTests.Infrastructure;

/// <summary>
/// A real directory in a container (ADR-0035): OpenLDAP over TLS, with a certificate from <see cref="FakeDirectory.Authority"/> and two
/// people. What <see cref="FakeDirectory"/> says is this project's own reading of LDAP; this one is somebody else's.
/// </summary>
public sealed class OpenLdap : IAsyncLifetime
{
    public const string BaseDn = "ou=staff,dc=contoso,dc=test";
    public const string AccountName = "cn=authserver,dc=contoso,dc=test";
    public const string AccountPassword = "a service account's password";
    public const string Domain = "contoso.example.test";
    public const string Ada = "ada@" + Domain;

    /// <summary>Two people have it.</summary>
    public const string Shared = "team@" + Domain;

    /// <summary>With what a filter would take for its own signs, and letters beyond ASCII.</summary>
    public const string AdaPassword = "pässword *)(uid=*) \\2a";

    public static readonly Guid AdaId = Guid.Parse("0d5bbd8e-9d6b-4a7e-8f0c-6a3b0a3f7c11");

    private const int LdapsPort = 6360;

    private const string Settings = $"""
        include /etc/openldap/schema/core.schema
        include /etc/openldap/schema/cosine.schema
        include /etc/openldap/schema/inetorgperson.schema
        allow bind_anon_cred
        TLSCACertificateFile /directory/authority
        TLSCertificateFile /directory/certificate
        TLSCertificateKeyFile /directory/secret
        modulepath /usr/lib/openldap
        moduleload back_mdb.so
        database mdb
        suffix "dc=contoso,dc=test"
        directory /tmp/people
        access to attrs=userPassword by anonymous auth by * none
        access to * by dn.exact="{AccountName}" read by * none
        """;

    private static readonly string People = $"""
        dn: dc=contoso,dc=test
        objectClass: dcObject
        objectClass: organization
        o: Contoso

        dn: {AccountName}
        objectClass: organizationalRole
        objectClass: simpleSecurityObject
        cn: authserver
        userPassword: {AccountPassword}

        dn: {BaseDn}
        objectClass: organizationalUnit
        ou: staff

        dn: uid=ada,{BaseDn}
        objectClass: inetOrgPerson
        uid: ada
        cn: Ada Lovelace
        sn: Lovelace
        givenName: Ada
        mail: ada.lovelace@{Domain}
        mail: {Ada}
        mail: {Shared}
        userPassword:: {Convert.ToBase64String(Encoding.UTF8.GetBytes(AdaPassword))}
        entryUUID: {AdaId}

        dn: uid=grace,{BaseDn}
        objectClass: inetOrgPerson
        uid: grace
        cn: Grace Hopper
        sn: Hopper
        mail: {Shared}
        userPassword: {AccountPassword}

        """;

    private readonly IContainer _container = Create();

    public int Port => _container.GetMappedPublicPort(LdapsPort);

    public async ValueTask InitializeAsync() => await _container.StartAsync(TestContext.Current.CancellationToken);

    public ValueTask DisposeAsync() => _container.DisposeAsync();

    private static IContainer Create()
    {
        using var certificate = FakeDirectory.Issue(FakeDirectory.Authority, FakeDirectory.Host);
        using var key = certificate.GetRSAPrivateKey()!;
        return new ContainerBuilder("osixia/openldap:2.6.15")
            .WithEntrypoint("sh", "-c")
            .WithCommand(
                "mkdir /tmp/people && slapadd -f /directory/settings -l /directory/people && " +
                $"exec slapd -f /directory/settings -h ldaps://0.0.0.0:{LdapsPort}/ -d 0")
            .WithResourceMapping(Encoding.UTF8.GetBytes(Settings), FilePath.Of("/directory/settings"))
            .WithResourceMapping(Encoding.UTF8.GetBytes(People), FilePath.Of("/directory/people"))
            .WithResourceMapping(Encoding.UTF8.GetBytes(FakeDirectory.Authority.ExportCertificatePem()), FilePath.Of("/directory/authority"))
            .WithResourceMapping(Encoding.UTF8.GetBytes(certificate.ExportCertificatePem()), FilePath.Of("/directory/certificate"))
            .WithResourceMapping(Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()), FilePath.Of("/directory/secret"))
            .WithPortBinding(LdapsPort, assignRandomHostPort: true)
            .WithWaitStrategy(Wait.ForUnixContainer().UntilExternalTcpPortIsAvailable(LdapsPort))
            .Build();
    }
}
