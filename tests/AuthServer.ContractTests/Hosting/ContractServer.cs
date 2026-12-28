using System.Text.RegularExpressions;

[assembly: AssemblyFixture(typeof(AuthServer.ContractTests.Hosting.ContractServer))]

namespace AuthServer.ContractTests.Hosting;

/// <summary>A client's id and secret, as a consumer's back end holds them.</summary>
public sealed record ContractCredentials(string ClientId, string Secret)
{
    // A record prints every member: never the secret, should credentials ever reach a message.
    public override string ToString() => $"{nameof(ContractCredentials)} {{ {nameof(ClientId)} = {ClientId} }}";
}

/// <summary>
/// The server the suite checks (ADR-0008): the real Host started in-process, or the one at <c>AUTHSERVER_CONTRACT_URL</c>. Tests see
/// only what a consumer sees: an HTTP client, the tenant's address and the credentials of a service client.
/// </summary>
public sealed partial class ContractServer : IAsyncLifetime
{
    public const string UrlVariable = "AUTHSERVER_CONTRACT_URL";
    public const string TenantVariable = "AUTHSERVER_CONTRACT_TENANT";
    public const string ClientIdVariable = "AUTHSERVER_CONTRACT_CLIENT_ID";
    public const string ClientSecretVariable = "AUTHSERVER_CONTRACT_CLIENT_SECRET";
    public const string OperatorClientIdVariable = "AUTHSERVER_CONTRACT_OPERATOR_CLIENT_ID";
    public const string OperatorClientSecretVariable = "AUTHSERVER_CONTRACT_OPERATOR_CLIENT_SECRET";

    /// <summary>The operators' tenant: the suite never runs its changes there.</summary>
    public const string SystemTenant = "system";

    private InProcessServer? _inProcess;

    /// <summary>Talks to the server. Its base address is the server's root.</summary>
    public HttpClient Http { get; private set; } = null!;

    /// <summary>The server's root, without a trailing slash: <c>https://idp.example.com</c>.</summary>
    public string Origin { get; private set; } = string.Empty;

    /// <summary>The tenant the suite works in.</summary>
    public string Tenant { get; private set; } = string.Empty;

    /// <summary>
    /// A service client of <see cref="Tenant"/> with <c>admin.users.manage</c>, <c>admin.audit.read</c>, <c>admin.clients.manage</c>,
    /// <c>admin.tenant.manage</c>, <c>admin.connections.manage</c> and <c>admin.scim.manage</c>.
    /// </summary>
    public ContractCredentials Client { get; private set; } = null!;

    /// <summary>A service client of the operators' tenant with <c>admin.tenants.manage</c>; null when none was given.</summary>
    public ContractCredentials? Operator { get; private set; }

    /// <summary>True against a server given by <see cref="UrlVariable"/>.</summary>
    public bool IsRemote => _inProcess is null;

    public async ValueTask InitializeAsync()
    {
        if (Environment.GetEnvironmentVariable(UrlVariable) is { Length: > 0 } url)
        {
            UseRemote(url);
            return;
        }

        _inProcess = new InProcessServer();
        await _inProcess.StartAsync();
        Http = _inProcess.CreateHttpClient();
        Origin = InProcessServer.Origin;
        Tenant = _inProcess.TenantSlug;
        Client = _inProcess.Client;
        Operator = _inProcess.Operator;
    }

    /// <summary>The issuer of <paramref name="tenant"/> (this suite's by default): its address on the server.</summary>
    public string Issuer(string? tenant = null) => $"{Origin}/t/{tenant ?? Tenant}";

    /// <summary>The absolute address of <paramref name="path"/> in <paramref name="tenant"/> (this suite's by default).</summary>
    public Uri Url(string path, string? tenant = null) => new($"{Issuer(tenant)}/{path.TrimStart('/')}");

    private void UseRemote(string url)
    {
        // The suite's secrets travel in its requests: in clear text only to a server on this machine.
        if (!Uri.TryCreate(url, UriKind.Absolute, out var origin) || !(origin.Scheme == "https" || origin is { Scheme: "http", IsLoopback: true }))
            throw new InvalidOperationException($"{UrlVariable} must be the server's absolute https address (http only for this machine).");

        var tenant = Required(TenantVariable);
        if (!SlugFormat().IsMatch(tenant))
            throw new InvalidOperationException($"{TenantVariable} must be a tenant's slug: lower-case letters, digits and dashes.");
        if (tenant == SystemTenant)
            throw new InvalidOperationException(
                $"The contract suite creates and erases users and clients: give it a tenant of its own, not '{SystemTenant}'.");

        Origin = origin.GetLeftPart(UriPartial.Authority);
        Tenant = tenant;
        Client = new ContractCredentials(Required(ClientIdVariable), Required(ClientSecretVariable));
        Operator = Environment.GetEnvironmentVariable(OperatorClientIdVariable) is { Length: > 0 } operatorId
            ? new ContractCredentials(operatorId, Required(OperatorClientSecretVariable))
            : null;
        // No redirects: a redirect is a contract failure, and following one would send a form's client secret elsewhere.
        Http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false }) { BaseAddress = new Uri(Origin) };
    }

    // A tenant's slug, as the server accepts it: checked before the comparison with the operators' tenant.
    [GeneratedRegex("^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$")]
    private static partial Regex SlugFormat();

    // The message names the variable, never its value: a secret must not reach the test output.
    private static string Required(string variable) =>
        Environment.GetEnvironmentVariable(variable) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"{variable} is required when {UrlVariable} is set. See README.md, \"Contract suite\".");

    public async ValueTask DisposeAsync()
    {
        Http?.Dispose();
        if (_inProcess is not null)
            await _inProcess.DisposeAsync();
    }
}
