using AuthServer.AspNetCore;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("AuthServer");
if (string.IsNullOrWhiteSpace(connectionString))
    throw new InvalidOperationException("ConnectionStrings:AuthServer is not configured. See README.md.");

builder.Services.AddAuthServer(builder.Configuration.GetSection(AuthServerOptions.SectionName));
builder.Services.AddAuthServerEntityFrameworkCore(connectionString);

var app = builder.Build();

if (app.Configuration.GetValue<bool>("Database:ApplyMigrationsOnStartup"))
    await app.Services.MigrateAuthServerDatabaseAsync();

await app.Services.EnsureAuthServerAdministratorAsync();

if (!app.Environment.IsDevelopment())
{
    app.UseExceptionHandler("/Auth/Error");
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();

app.MapStaticAssets();
app.MapRazorPages();
app.MapAuthServer();
app.MapGet("/", () => Results.LocalRedirect("~/Auth"));

app.Run();

public partial class Program;
