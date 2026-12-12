using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Protocol;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection.Extensions;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthServerServiceCollectionExtensions
{
    /// <summary>
    /// Adds the OpenID Connect server, its sign-in pages and its admin pages. Call
    /// <c>AddAuthServerEntityFrameworkCore</c> as well for storage.
    /// </summary>
    /// <remarks>
    /// Nothing app-wide is changed: no default authentication scheme, no global route or filter. Everything the
    /// server registers is named, so it can share a process with an app that has its own sign-in.
    /// </remarks>
    public static IServiceCollection AddAuthServer(this IServiceCollection services, IConfiguration configuration)
    {
        var options = configuration.Get<AuthServerOptions>() ?? new AuthServerOptions();
        services.Configure<AuthServerOptions>(configuration);
        services.Configure<SmtpOptions>(configuration.GetSection(nameof(AuthServerOptions.Smtp)));
        services.TryAddSingleton(TimeProvider.System);

        AddIdentity(services);
        AddSessionCookie(services, options);
        AddOpenIddictServer(services, options);

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthServerDefaults.SignedInPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser())
            .AddPolicy(AuthServerDefaults.AdministratorPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireClaim(AdminClaims.Type, AdminClaims.Global));

        services.AddRazorPages(pages =>
        {
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Index", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaFolder(AuthServerDefaults.Area, "/Admin", AuthServerDefaults.AdministratorPolicy);
        });

        services.TryAddScoped<ClientService>();
        services.TryAddScoped<ScopeService>();

        if (string.IsNullOrWhiteSpace(options.Smtp.Host))
            services.TryAddSingleton<IEmailSender, LogEmailSender>();
        else
            services.TryAddSingleton<IEmailSender, SmtpEmailSender>();

        return services;
    }

    private static void AddIdentity(IServiceCollection services)
    {
        // AddIdentityCore rather than AddIdentity: AddIdentity would take over the app's default schemes.
        services.AddIdentityCore<User>(identity =>
            {
                identity.User.RequireUniqueEmail = true;
                identity.SignIn.RequireConfirmedEmail = true;
                identity.Password.RequiredLength = 8;
                identity.Password.RequireDigit = true;
                identity.Password.RequireLowercase = true;
                identity.Password.RequireUppercase = true;
                identity.Password.RequireNonAlphanumeric = false;
            })
            .AddSignInManager<AuthServerSignInManager>()
            .AddDefaultTokenProviders();

        services.TryAddScoped<ISecurityStampValidator, SecurityStampValidator<User>>();
        services.Configure<SecurityStampValidatorOptions>(validator =>
        {
            // When the stamp check refreshes the session, keep when and how the user signed in.
            validator.OnRefreshingPrincipal = context =>
            {
                var current = context.CurrentPrincipal?.Identity as ClaimsIdentity;
                var refreshed = context.NewPrincipal?.Identity as ClaimsIdentity;
                if (current is null || refreshed is null)
                    return Task.CompletedTask;

                foreach (var claim in current.FindAll(c => c.Type is Claims.AuthenticationTime or ClaimTypes.AuthenticationMethod))
                {
                    if (!refreshed.HasClaim(c => c.Type == claim.Type))
                        refreshed.AddClaim(new Claim(claim.Type, claim.Value, claim.ValueType));
                }

                return Task.CompletedTask;
            };
        });
    }

    private static void AddSessionCookie(IServiceCollection services, AuthServerOptions options)
    {
        services.AddAuthentication()
            .AddCookie(AuthServerDefaults.AuthenticationScheme, cookie =>
            {
                cookie.Cookie.Name = ".AuthServer.Session";
                cookie.Cookie.HttpOnly = true;
                cookie.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                cookie.Cookie.SameSite = SameSiteMode.Lax;
                cookie.LoginPath = AuthServerDefaults.LoginPath;
                cookie.LogoutPath = AuthServerDefaults.LogoutPath;
                cookie.AccessDeniedPath = AuthServerDefaults.AccessDeniedPath;
                cookie.ExpireTimeSpan = options.SessionLifetime;
                cookie.SlidingExpiration = true;
                cookie.Events = new CookieAuthenticationEvents
                {
                    // Ends sessions when the password changes or the account is locked.
                    OnValidatePrincipal = SecurityStampValidator.ValidatePrincipalAsync,
                    OnSigningIn = context =>
                    {
                        if (context.Principal?.Identity is ClaimsIdentity identity && !identity.HasClaim(c => c.Type == Claims.AuthenticationTime))
                        {
                            var now = context.HttpContext.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow();
                            identity.AddClaim(AuthenticationTime.CreateClaim(now));
                        }

                        return Task.CompletedTask;
                    },
                };
            });
    }

    private static void AddOpenIddictServer(IServiceCollection services, AuthServerOptions options)
    {
        services.AddOpenIddict()
            .AddServer(server =>
            {
                server.SetAuthorizationEndpointUris("connect/authorize")
                    .SetTokenEndpointUris("connect/token")
                    .SetEndSessionEndpointUris("connect/logout")
                    .SetUserInfoEndpointUris("connect/userinfo");

                server.AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .RequireProofKeyForCodeExchange();

                server.RegisterScopes(Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.OfflineAccess);

                server.SetAccessTokenLifetime(options.AccessTokenLifetime)
                    .SetRefreshTokenLifetime(options.RefreshTokenLifetime);

                // Signed but not encrypted: any app, on any stack, validates access tokens with the
                // public keys published at /.well-known/jwks, without holding a secret of ours.
                server.DisableAccessTokenEncryption();

                AddCredentials(server, options.Credentials);

                server.UseAspNetCore()
                    .EnableAuthorizationEndpointPassthrough()
                    .EnableTokenEndpointPassthrough()
                    .EnableEndSessionEndpointPassthrough()
                    .EnableUserInfoEndpointPassthrough();
            });
    }

    private static void AddCredentials(OpenIddictServerBuilder server, CredentialsOptions credentials)
    {
        switch (credentials.Mode)
        {
            case CredentialsMode.Development:
                server.AddDevelopmentEncryptionCertificate().AddDevelopmentSigningCertificate();
                break;

            case CredentialsMode.Ephemeral:
                server.AddEphemeralEncryptionKey().AddEphemeralSigningKey();
                break;

            default:
                server.AddSigningCertificate(LoadCertificate(credentials.Signing, nameof(CredentialsOptions.Signing)))
                    .AddEncryptionCertificate(LoadCertificate(credentials.Encryption, nameof(CredentialsOptions.Encryption)));
                break;
        }
    }

    private static X509Certificate2 LoadCertificate(CertificateOptions? certificate, string name)
    {
        if (string.IsNullOrWhiteSpace(certificate?.Path))
            throw new InvalidOperationException(
                $"AuthServer:Credentials:{name}:Path is not configured. Provide signing and encryption certificates, " +
                "or set AuthServer:Credentials:Mode to Development on a developer machine.");

        return X509CertificateLoader.LoadPkcs12FromFile(certificate.Path, certificate.Password);
    }
}
