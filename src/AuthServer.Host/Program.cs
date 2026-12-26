using System.Net;
using System.Security.Cryptography.X509Certificates;
using AuthServer.AspNetCore;
using AuthServer.EntityFrameworkCore;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("AuthServer");
if (string.IsNullOrWhiteSpace(connectionString))
    throw new InvalidOperationException("ConnectionStrings:AuthServer is not configured. See README.md.");

var authServer = builder.Configuration.GetSection(AuthServerOptions.SectionName);

// The tenants' signing keys are protected with Data Protection, so its key ring must outlive the process and be shared
// by every instance: it's kept in the database. In production (Certificates mode) it must be encrypted with a certificate,
// or a copy of the database alone would give away every tenant's signing key.
var dataProtection = builder.Services.AddDataProtection()
    .SetApplicationName("AuthServer")
    .PersistKeysToDbContext<AuthServerDbContext>();
if (builder.Configuration["DataProtection:Certificate:Path"] is { Length: > 0 } certificatePath)
    dataProtection.ProtectKeysWithCertificate(
        X509CertificateLoader.LoadPkcs12FromFile(certificatePath, builder.Configuration["DataProtection:Certificate:Password"]));
else if (authServer.GetValue("Credentials:Mode", CredentialsMode.Certificates) == CredentialsMode.Certificates)
    throw new InvalidOperationException(
        "DataProtection:Certificate:Path is required in the Certificates credentials mode: it encrypts the Data Protection key ring, " +
        "which protects the tenants' signing keys in the database. See README.md.");

builder.Services.AddAuthServer(authServer);
builder.Services.AddAuthServerEntityFrameworkCore(connectionString);

// /health/live answers while the process runs; /health/ready once startup is done and the database answers (ADR-0009).
builder.Services.AddHealthChecks().AddAuthServerDatabase("ready");

// Behind a TLS proxy: the client's address and scheme come from the proxies named here, and from no one else. With none named, the
// headers are ignored: ASP.NET Core trusts every sender when both lists are empty, which is what its own switch,
// ASPNETCORE_FORWARDEDHEADERS_ENABLED, sets up. So that switch is refused, and so is a network that takes in every address.
if (string.Equals(builder.Configuration["FORWARDEDHEADERS_ENABLED"], "true", StringComparison.OrdinalIgnoreCase))
    throw new InvalidOperationException(
        "ASPNETCORE_FORWARDEDHEADERS_ENABLED makes ASP.NET Core trust forwarded headers from every sender. Leave it unset, and name " +
        "the proxies in ForwardedHeaders:KnownProxies or ForwardedHeaders:KnownNetworks. See README.md.");
var knownProxies = (builder.Configuration.GetSection("ForwardedHeaders:KnownProxies").Get<string[]>() ?? [])
    .Select(proxy => IPAddress.TryParse(proxy, out var address) ? address
        : throw new InvalidOperationException($"ForwardedHeaders:KnownProxies holds '{proxy}', which isn't an IP address."))
    .ToList();
var knownNetworks = (builder.Configuration.GetSection("ForwardedHeaders:KnownNetworks").Get<string[]>() ?? [])
    .Select(network => !System.Net.IPNetwork.TryParse(network, out var parsed)
        ? throw new InvalidOperationException($"ForwardedHeaders:KnownNetworks holds '{network}', which isn't a network such as 10.0.0.0/8.")
        : parsed.PrefixLength == 0
        ? throw new InvalidOperationException($"ForwardedHeaders:KnownNetworks holds '{network}', which takes in every address: name the proxies' network.")
        : parsed)
    .ToList();
// How many proxies a request passes through, one after the other: past the first, the address is still a proxy's. Never more than
// there are, or a client inside a known network could choose its own address.
var forwardLimit = builder.Configuration.GetValue("ForwardedHeaders:ForwardLimit", 1);
if (forwardLimit < 1)
    throw new InvalidOperationException("ForwardedHeaders:ForwardLimit must be at least 1: how many proxies a request passes through.");
var behindProxy = knownProxies.Count > 0 || knownNetworks.Count > 0;
if (behindProxy)
{
    builder.Services.Configure<ForwardedHeadersOptions>(options =>
    {
        options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
        options.ForwardLimit = forwardLimit;
        options.KnownProxies.Clear();
        options.KnownIPNetworks.Clear();
        knownProxies.ForEach(options.KnownProxies.Add);
        knownNetworks.ForEach(options.KnownIPNetworks.Add);
    });
}

var app = builder.Build();

if (app.Configuration.GetValue<bool>("Database:ApplyMigrationsOnStartup"))
    await app.Services.MigrateAuthServerDatabaseAsync();

await app.Services.InitializeAuthServerAsync();

if (behindProxy)
    app.UseForwardedHeaders();

// Before the HTTPS redirection, so a probe on the HTTP port gets its answer. The status alone, never the checks' details.
app.UseHealthChecks("/health/live", new HealthCheckOptions { Predicate = _ => false });
app.UseHealthChecks("/health/ready", new HealthCheckOptions { Predicate = check => check.Tags.Contains("ready") });

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Auth/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseAuthServerTenancy();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages();
app.MapAuthServer();
app.MapGet("/", () => Results.LocalRedirect("~/t/system/Auth"));

app.Run();

public partial class Program;
