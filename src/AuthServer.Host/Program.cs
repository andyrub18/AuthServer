using System.Security.Cryptography.X509Certificates;
using AuthServer.AspNetCore;
using AuthServer.EntityFrameworkCore;
using Microsoft.AspNetCore.DataProtection;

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

var app = builder.Build();

if (app.Configuration.GetValue<bool>("Database:ApplyMigrationsOnStartup"))
    await app.Services.MigrateAuthServerDatabaseAsync();

await app.Services.InitializeAuthServerAsync();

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
