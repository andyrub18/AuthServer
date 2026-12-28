using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;

namespace AuthServer.Tests;

/// <summary>ADR-0030: what a tenant's connection to an identity provider may be, and what an event says of a change to one.</summary>
public sealed class ConnectionServiceTests
{
    private static readonly ConnectionInput Generic = new(
        ConnectionKind.Oidc, "Contoso", "app", "a secret of theirs", ["contoso.test"], Issuer: "https://idp.contoso.test/realms/staff");

    private readonly FakeAudit _audit = new();
    private readonly FakeConnections _store = new();

    private ConnectionService Service => new(_store, _audit.Service, TimeProvider.System);

    private static CancellationToken Cancellation => TestContext.Current.CancellationToken;

    [Fact]
    public async Task An_issuer_is_kept_exactly_as_the_provider_writes_it()
    {
        foreach (var issuer in new[] { "https://idp.contoso.test", "https://idp.contoso.test/", "https://idp.contoso.test:8443/a/B" })
            Assert.Equal(issuer, (await Service.CreateAsync(Generic with { Issuer = $" {issuer} " }, Cancellation)).Value!.Issuer);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("idp.contoso.test")]
    [InlineData("http://idp.contoso.test")]
    [InlineData("ftp://idp.contoso.test")]
    [InlineData("https://user:password@idp.contoso.test")]
    [InlineData("https://idp.contoso.test/?tenant=1")]
    [InlineData("https://idp.contoso.test/#here")]
    // Their own kinds check what these two really say of an address.
    [InlineData("https://accounts.google.com")]
    [InlineData("https://ACCOUNTS.google.com/")]
    [InlineData("https://login.microsoftonline.com/common/v2.0")]
    [InlineData("https://login.microsoftonline.com/0a4f9f0c-7a3c-4a53-9a5a-6f2f4f1f0c11/v2.0")]
    public async Task A_generic_connection_s_issuer_is_an_https_address_of_a_provider_without_a_kind(string? issuer)
    {
        var result = await Service.CreateAsync(Generic with { Issuer = issuer }, Cancellation);

        Assert.Equal(ConnectionService.Invalid.Code, result.Code);
        Assert.Empty(_store.All);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("common")]
    [InlineData("organizations")]
    [InlineData("consumers")]
    [InlineData("contoso.onmicrosoft.com")]
    [InlineData("00000000-0000-0000-0000-000000000000")]
    [InlineData("9188040d-6c67-4c5b-b112-36a304b66dad")]
    public async Task An_Entra_connection_names_one_directory_never_one_that_takes_anyone(string? directory)
    {
        var result = await Service.CreateAsync(Generic with { Kind = ConnectionKind.Entra, Issuer = null, DirectoryId = directory }, Cancellation);

        Assert.Equal(ConnectionService.Invalid.Code, result.Code);
    }

    [Fact]
    public async Task Each_kind_builds_its_own_issuer()
    {
        var directory = Guid.NewGuid();

        var entra = await Service.CreateAsync(Generic with { Kind = ConnectionKind.Entra, Issuer = null, DirectoryId = $"{{{directory.ToString().ToUpperInvariant()}}}" }, Cancellation);
        var google = await Service.CreateAsync(Generic with { Kind = ConnectionKind.Google, Issuer = null, Domains = ["fabrikam.test"] }, Cancellation);

        Assert.Equal($"https://login.microsoftonline.com/{directory}/v2.0", entra.Value!.Issuer);
        Assert.Equal("https://accounts.google.com", google.Value!.Issuer);
        foreach (var mixed in new[]
        {
            Generic with { DirectoryId = directory.ToString() },
            Generic with { Kind = ConnectionKind.Google },
            Generic with { Kind = ConnectionKind.Entra, DirectoryId = directory.ToString() },
        })
            Assert.Equal(ConnectionService.Invalid.Code, (await Service.CreateAsync(mixed, Cancellation)).Code);
    }

    [Fact]
    public async Task Every_mistake_is_told_at_once_and_none_quotes_what_was_typed()
    {
        var result = await Service.CreateAsync(new ConnectionInput(
            ConnectionKind.Google, " ", new string('a', 201), "a\nsecret", ["contoso.test", "*.contoso.test"]), Cancellation);

        // What failed, then why: the name, the client id, the secret and a domain.
        Assert.Equal(5, result.Errors.Count);
        Assert.DoesNotContain(result.Errors, error => error.Contains("a\nsecret", StringComparison.Ordinal) || error.Contains("*.", StringComparison.Ordinal));
        Assert.Empty(_audit.Events);
    }

    [Fact]
    public async Task An_event_names_what_changed_and_what_each_rule_now_is_never_a_value()
    {
        var id = (await Service.CreateAsync(Generic, Cancellation)).Value!.Id;

        await Service.UpdateAsync(id, new ConnectionChanges(
            Name: "Fabrikam", ClientId: "app", ClientSecret: "another secret", Domains: ["CONTOSO.test", "fabrikam.test"], Required: true, Enabled: true), Cancellation);
        // As it is already: nothing to record.
        await Service.UpdateAsync(id, new ConnectionChanges(Name: " Fabrikam ", Domains: ["fabrikam.test", "contoso.test"], Required: true), Cancellation);

        Assert.Equal([AuditActions.ConnectionCreated, AuditActions.ConnectionUpdated], _audit.Events.Select(e => e.Action));
        var data = AuditService.DataOf(_audit.Events[1]);
        Assert.Equal(new Dictionary<string, string> { ["fields"] = "name client_secret domains required", ["required"] = "true" }, data);
        Assert.Equal(["contoso.test", "fabrikam.test"], _store.All.Single().ToDetails().Domains);
        Assert.Equal("another secret", _store.Secret);
        Assert.All(_audit.Events, e => Assert.DoesNotContain("secret of theirs", e.Data ?? ""));
    }

    [Fact]
    public void What_a_connection_holds_never_shows_in_its_records_text()
    {
        Assert.DoesNotContain("secret", Generic.ToString());
        Assert.DoesNotContain("hidden", new ConnectionChanges(ClientSecret: "hidden").ToString());
        Assert.DoesNotContain("ada", new ExternalIdentity("ada-id", "ada@contoso.test", "Ada").ToString(), StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("ada@contoso.test", false, true)]
    [InlineData("ada@Contoso.TEST", false, true)]
    [InlineData("ada@sub.contoso.test", false, false)]
    [InlineData("ada@fabrikam.test", false, false)]
    [InlineData("ada@contoso.test", true, false)]
    [InlineData(null, false, false)]
    public async Task A_required_provider_is_the_only_way_in_for_its_domains_and_never_for_an_administrator(string? email, bool administrator, bool only)
    {
        var connection = (await Service.CreateAsync(Generic with { Required = true }, Cancellation)).Value!;
        var user = new User { Email = email, IsAdministrator = administrator };

        Assert.Equal(only, await Service.IsOnlyWayInAsync(user, Cancellation));
        Assert.Equal(only ? connection.Id : null, await Service.FindOnlyWayInAsync(user, Cancellation));
    }

    [Theory]
    [InlineData("contoso.test", "contoso.test")]
    [InlineData(" CONTOSO.Test ", "contoso.test")]
    [InlineData("münchen.example", "xn--mnchen-3ya.example")]
    [InlineData("XN--MNCHEN-3YA.example", "xn--mnchen-3ya.example")]
    [InlineData("", null)]
    [InlineData("@contoso.test", null)]
    [InlineData("ada@contoso.test", null)]
    [InlineData("*.contoso.test", null)]
    [InlineData("contoso.test.", null)]
    [InlineData("contoso..test", null)]
    [InlineData("10.0.0.1", null)]
    [InlineData("[::1]", null)]
    [InlineData("https://contoso.test", null)]
    [InlineData("contoso.test/path", null)]
    [InlineData("con toso.test", null)]
    public void A_domain_has_one_form(string typed, string? stored) => Assert.Equal(stored, EmailDomain.Normalize(typed));

    [Theory]
    [InlineData("ada@contoso.test", "contoso.test")]
    [InlineData("ada@evil.test@contoso.test", null)]
    [InlineData("\"ada@evil.test\"@contoso.test", null)]
    [InlineData("@contoso.test", null)]
    [InlineData("contoso.test", null)]
    [InlineData("ada@", null)]
    [InlineData(null, null)]
    public void An_address_names_one_domain_or_none(string? email, string? domain) => Assert.Equal(domain, EmailDomain.Of(email));

    [Fact]
    public void A_linked_user_is_active_without_a_password()
    {
        Assert.Equal(UserStatus.Invited, new User().Status);
        Assert.Equal(UserStatus.Active, new User { HasExternalLogin = true }.Status);
        Assert.Equal(UserStatus.Disabled, new User { HasExternalLogin = true, DisabledAt = DateTimeOffset.UtcNow }.Status);
    }

    private sealed class FakeConnections : IConnectionStore
    {
        public List<Connection> All { get; } = [];

        public string? Secret { get; private set; }

        public Task<IReadOnlyList<ConnectionDetails>> ListAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult<IReadOnlyList<ConnectionDetails>>([.. All.Select(connection => connection.ToDetails())]);

        public Task<ConnectionDetails?> FindAsync(Guid id, CancellationToken cancellationToken = default) =>
            Task.FromResult(All.Find(connection => connection.Id == id)?.ToDetails());

        public Task<string?> FindSecretAsync(Guid id, CancellationToken cancellationToken = default) => Task.FromResult(Secret);

        public Task<Guid?> FindRequiredForAsync(string domain, CancellationToken cancellationToken = default) =>
            Task.FromResult(
                All.Find(connection => connection is { Enabled: true, Required: true } && connection.Domains.Exists(its => its.Domain == domain))?.Id);

        public Task<ConnectionSave> AddAsync(Connection connection, string secret, int most, CancellationToken cancellationToken = default)
        {
            All.Add(connection);
            Secret = secret;
            return Task.FromResult(ConnectionSave.Saved);
        }

        public Task<ConnectionSave> ChangeAsync(Guid id, Func<Connection, bool> change, string? secret, CancellationToken cancellationToken = default)
        {
            change(All.Single(connection => connection.Id == id));
            Secret = secret ?? Secret;
            return Task.FromResult(ConnectionSave.Saved);
        }

        public Task<int?> DeleteAsync(Guid id, CancellationToken cancellationToken = default) => Task.FromResult<int?>(0);
    }
}
