using System.Text;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.Connections;

namespace AuthServer.Tests;

/// <summary>ADR-0035: what a directory's answer says of a person, and which directories a server's settings may name.</summary>
public sealed class LdapRulesTests
{
    private static readonly ConnectionDetails Contoso = new(
        Guid.NewGuid(), ConnectionKind.Ldap, "Contoso", null, "cn=authserver", ["contoso.test"], false, false, false, true, default, default,
        Ldap: new LdapServer("dc1.contoso.test", 636, "dc=contoso,dc=test", LdapDirectoryType.ActiveDirectory, 5));

    [Theory]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 52e, v3839", LdapProvider.WrongPassword)]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 525, v3839", LdapProvider.WrongPassword)]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 532, v3839", LdapProvider.PasswordExpired)]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 773, v3839", LdapProvider.PasswordExpired)]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 533, v3839", LdapProvider.Disabled)]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 701, v3839", LdapProvider.Disabled)]
    [InlineData("80090308: LdapErr: DSID-0C09042A, comment: AcceptSecurityContext error, data 775, v3839", LdapProvider.LockedOut)]
    [InlineData("data", LdapProvider.WrongPassword)]
    [InlineData(" data ", LdapProvider.WrongPassword)]
    [InlineData("the words of someone else", LdapProvider.WrongPassword)]
    [InlineData("", LdapProvider.WrongPassword)]
    public void Active_Directory_s_reason_is_read_from_its_text(string text, string error)
    {
        Assert.Equal(error, LdapProvider.ErrorOf(LdapDirectoryType.ActiveDirectory, new LdapResult(49, text)));

        // Another directory's text means nothing here, and neither does this one's with another code.
        Assert.Equal(LdapProvider.WrongPassword, LdapProvider.ErrorOf(LdapDirectoryType.Other, new LdapResult(49, text)));
        Assert.Equal(LdapProvider.WrongPassword, LdapProvider.ErrorOf(LdapDirectoryType.ActiveDirectory, new LdapResult(53, text)));
    }

    [Fact]
    public void A_person_s_id_is_the_one_that_never_changes()
    {
        var id = Guid.Parse("0f8fad5b-d9cb-469f-a165-70867728950e");
        var entry = Entry(("objectGUID", [id.ToByteArray()]), ("entryUUID", ["7C9E6679-7425-40DE-944B-E07FC1F90AE7"u8.ToArray()]));

        Assert.Equal("0f8fad5b-d9cb-469f-a165-70867728950e", LdapProvider.IdOf(LdapDirectoryType.ActiveDirectory, entry));
        Assert.Equal("7c9e6679-7425-40de-944b-e07fc1f90ae7", LdapProvider.IdOf(LdapDirectoryType.Other, entry));
        foreach (var type in Enum.GetValues<LdapDirectoryType>())
        {
            Assert.Null(LdapProvider.IdOf(type, Entry()));
            Assert.Null(LdapProvider.IdOf(type, Entry(("objectGUID", []), ("entryUUID", []))));
            Assert.Null(LdapProvider.IdOf(type, Entry(("objectGUID", [new byte[16]]), ("entryUUID", [Encoding.UTF8.GetBytes(Guid.Empty.ToString())]))));
            Assert.Null(LdapProvider.IdOf(type, Entry(("objectGUID", [new byte[15]]), ("entryUUID", ["ada"u8.ToArray()]))));
            // Two say nothing: which one would stay?
            Assert.Null(LdapProvider.IdOf(type, Entry(
                ("objectGUID", [id.ToByteArray(), Guid.NewGuid().ToByteArray()]),
                ("entryUUID", [Encoding.UTF8.GetBytes(id.ToString()), Encoding.UTF8.GetBytes(Guid.NewGuid().ToString())]))));
        }
    }

    [Theory]
    [InlineData("ada@contoso.test", "ada@contoso.test", "ada@contoso.test")]
    // The directory's own spelling.
    [InlineData("Ada@Contoso.test", "ada@contoso.test", "Ada@Contoso.test")]
    // Several: the one that was typed.
    [InlineData("a@contoso.test|b@contoso.test", "b@contoso.test", "b@contoso.test")]
    // One, found by a user name.
    [InlineData("ada.lovelace@contoso.test", "alovelace@contoso.test", "ada.lovelace@contoso.test")]
    // Several, found by a user name: none was named.
    [InlineData("a@contoso.test|b@contoso.test", "alovelace@contoso.test", null)]
    // A user name that looks like an address isn't one.
    [InlineData("", "alovelace@contoso.test", null)]
    // Another domain's, or not plain letters.
    [InlineData("ada@fabrikam.test", "ada@contoso.test", null)]
    [InlineData("adá@contoso.test", "ada@contoso.test", null)]
    [InlineData("ada@contoso.test@fabrikam.test", "ada@contoso.test", null)]
    public void A_person_s_address_is_the_directory_s_word_and_only_in_the_connection_s_domains(string mail, string typed, string? address)
    {
        var values = mail.Split('|', StringSplitOptions.RemoveEmptyEntries).Select(Encoding.UTF8.GetBytes).ToArray();

        Assert.Equal(address, LdapProvider.AddressOf(Contoso, Entry(("mail", values)), typed));
    }

    [Fact]
    public void A_directory_is_allowed_for_one_tenant_at_one_port()
    {
        var settings = new LdapSettings { Allowed = [new("contoso", "dc1.contoso.test", 636), new("fabrikam", "dc1.fabrikam.test", 3269)] };
        var contoso = new CurrentContoso().Current;

        Assert.True(settings.Allows(contoso, "dc1.contoso.test", 636));
        Assert.True(settings.Allows(contoso, "DC1.Contoso.test", 636));
        Assert.False(settings.Allows(contoso, "dc1.contoso.test", 3269));
        Assert.False(settings.Allows(contoso, "dc2.contoso.test", 636));
        Assert.False(settings.Allows(contoso, "dc1.fabrikam.test", 3269));
        Assert.False(settings.Allows(null, "dc1.contoso.test", 636));
        Assert.Empty(new LdapSettings().Allowed);
    }

    [Theory]
    [InlineData("contoso", "dc1.contoso.test", 636, true)]
    [InlineData("contoso", "10.0.0.5", 3269, true)]
    [InlineData("contoso", "::1", 636, true)]
    [InlineData("", "dc1.contoso.test", 636, false)]
    [InlineData("Contoso Ltd", "dc1.contoso.test", 636, false)]
    [InlineData("contoso", "", 636, false)]
    [InlineData("contoso", "ldaps://dc1.contoso.test", 636, false)]
    [InlineData("contoso", "dc1.contoso.test:636", 636, false)]
    [InlineData("contoso", "*", 636, false)]
    [InlineData("contoso", "dc1.contoso.test", 0, false)]
    [InlineData("contoso", "dc1.contoso.test", 65536, false)]
    public void The_operator_s_list_names_each_directory_whole(string tenant, string host, int port, bool isRight)
    {
        var options = new ConnectionOptions
        {
            Directories = [new() { Tenant = "fabrikam", Host = "dc1.fabrikam.test" }, new() { Tenant = tenant, Host = host, Port = port }],
        };

        var problem = options.Problem();

        Assert.Equal(isRight, problem is null);
        if (!isRight)
            Assert.StartsWith("AuthServer:Connections:Directories:1 ", problem);
    }

    private static LdapEntry Entry(params (string Name, byte[][] Values)[] attributes) =>
        new("cn=someone", attributes.ToDictionary(attribute => attribute.Name, attribute => (IReadOnlyList<byte[]>)attribute.Values));
}
