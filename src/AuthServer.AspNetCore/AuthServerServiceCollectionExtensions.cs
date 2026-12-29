using System.Security.Claims;
using System.Security.Cryptography.X509Certificates;
using AuthServer.AspNetCore;
using AuthServer.AspNetCore.AdminApi;
using AuthServer.AspNetCore.Audit;
using AuthServer.AspNetCore.Endpoints;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.Localization;
using AuthServer.AspNetCore.Protocol;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Directories;
using AuthServer.Core.Email;
using AuthServer.Core.Seeding;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace Microsoft.Extensions.DependencyInjection;

public static class AuthServerServiceCollectionExtensions
{
    /// <summary>
    /// Adds the OpenID Connect server, its sign-in pages and its admin pages, for every tenant. Call
    /// <c>AddAuthServerEntityFrameworkCore</c> as well for storage, and <c>UseAuthServerTenancy()</c> before <c>UseRouting()</c>.
    /// </summary>
    /// <remarks>
    /// Nothing app-wide is changed: no default authentication scheme, no global route or filter. Everything the
    /// server registers is named, so it can share a process with an app that has its own sign-in.
    /// </remarks>
    public static IServiceCollection AddAuthServer(this IServiceCollection services, IConfiguration configuration)
    {
        var options = configuration.Get<AuthServerOptions>() ?? new AuthServerOptions();
        var lifetimes = new LifetimeSettings();
        SetLifetimes(lifetimes, options);
        if (lifetimes.Problems(LifetimeSettingNames) is [var lifetimeProblem, ..])
            throw new InvalidOperationException(lifetimeProblem);
        foreach (var (name, lifetime) in new[]
                 {
                     (nameof(options.EmailVerificationLifetime), options.EmailVerificationLifetime),
                     (nameof(options.InvitationLifetime), options.InvitationLifetime),
                     (nameof(options.PasswordResetLifetime), options.PasswordResetLifetime),
                     (nameof(options.EmailChangeLifetime), options.EmailChangeLifetime),
                 })
        {
            if (lifetime <= TimeSpan.Zero || lifetime > ActionTokenService.MaxLifetime)
                throw new InvalidOperationException($"AuthServer:{name} must be positive and at most {ActionTokenService.MaxLifetime.TotalDays} days.");
        }
        if (options.LinkRequestInterval < TimeSpan.Zero || options.LinkRequestInterval > TimeSpan.FromDays(1))
            throw new InvalidOperationException("AuthServer:LinkRequestInterval must be from 0 (off) to 1 day.");
        if (options.AuditRetention < AuditSettings.MinRetention || options.AuditRetention > AuditSettings.MaxRetention)
            throw new InvalidOperationException(
                $"AuthServer:AuditRetention must be from {AuditSettings.MinRetention.TotalDays} to {AuditSettings.MaxRetention.TotalDays} days, " +
                "written as days (365) or days and a time (365.00:00:00).");
        if ((options.RateLimits.Problem() ?? options.Connections.Problem()) is { } problem)
            throw new InvalidOperationException(problem);
        var themes = ReadThemes(configuration);
        if (options.PublicOrigin is { } origin
            && (!origin.IsAbsoluteUri || (origin.Scheme != Uri.UriSchemeHttps && origin.Scheme != Uri.UriSchemeHttp)
                || !string.IsNullOrEmpty(origin.Query) || !string.IsNullOrEmpty(origin.Fragment)))
            throw new InvalidOperationException("AuthServer:PublicOrigin must be an absolute http or https URL, without a query or fragment.");
        if (!PasskeyDomain.IsAllowed(options))
            throw new InvalidOperationException(
                "AuthServer:Passkeys:Domain must be the host of AuthServer:PublicOrigin, or a parent domain of it, such as example.com for id.example.com.");
        services.Configure<AuthServerOptions>(configuration);
        services.AddOptions<AuthServerOptions>().ValidateOnStart();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IValidateOptions<AuthServerOptions>, AuthServerOptionsValidator>());
        services.Configure<SmtpOptions>(configuration.GetSection(nameof(AuthServerOptions.Smtp)));
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddScoped<TenantContext>();
        services.TryAddScoped<ITenantContext>(provider => provider.GetRequiredService<TenantContext>());

        AddIdentity(services);
        AddSessionCookie(services);
        AddTwoFactorCookie(services);
        AddOpenIddictServer(services, options);
        services.AddAuthentication()
            .AddScheme<AuthenticationSchemeOptions, AdminApiAuthenticationHandler>(AuthServerDefaults.AdminApiAuthenticationScheme, null);

        services.AddAuthorizationBuilder()
            .AddPolicy(AuthServerDefaults.SignedInPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser())
            .AddPolicy(AuthServerDefaults.AdministratorPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireClaim(AuthServerClaims.Administrator, "true"))
            .AddPolicy(AuthServerDefaults.OperatorPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireClaim(AuthServerClaims.Administrator, "true")
                .RequireAssertion(context => context.Resource is HttpContext http
                    && http.RequestServices.GetRequiredService<ITenantContext>().Current?.IsSystem == true))
            // admin.users.manage includes reading (ADR-0004).
            .AddPolicy(AuthServerDefaults.AdminUsersReadPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.UsersRead) || context.User.HasScope(AdminScopes.UsersManage)))
            .AddPolicy(AuthServerDefaults.AdminUsersManagePolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.UsersManage)))
            .AddPolicy(AuthServerDefaults.AdminAuditReadPolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.AuditRead)))
            .AddPolicy(AuthServerDefaults.AdminClientsManagePolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.ClientsManage)))
            // ClientService grants the scope only in the operators' tenant; the policy checks the tenant too (ADR-0007).
            .AddPolicy(AuthServerDefaults.AdminTenantsManagePolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.TenantsManage)
                    && context.Resource is HttpContext http
                    && http.RequestServices.GetRequiredService<ITenantContext>().Current?.IsSystem == true))
            .AddPolicy(AuthServerDefaults.AdminTenantManagePolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.TenantManage)))
            .AddPolicy(AuthServerDefaults.AdminConnectionsManagePolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.ConnectionsManage)))
            .AddPolicy(AuthServerDefaults.ScimManagePolicy, policy => policy
                .AddAuthenticationSchemes(AuthServerDefaults.AdminApiAuthenticationScheme)
                .RequireAuthenticatedUser()
                .RequireAssertion(context => context.User.HasScope(AdminScopes.ScimManage)));

        services.AddRazorPages(pages =>
        {
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Index", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/ChangePassword", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/ChangeEmail", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/TwoStep", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/TwoStepSetup", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/Passkeys", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/PasskeyAdd", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/PasskeyRemove", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/ExternalLogins", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/ExternalLoginAdd", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaPage(AuthServerDefaults.Area, "/Account/ExternalLoginRemove", AuthServerDefaults.SignedInPolicy);
            pages.Conventions.AuthorizeAreaFolder(AuthServerDefaults.Area, "/Admin", AuthServerDefaults.AdministratorPolicy);
            pages.Conventions.AuthorizeAreaFolder(AuthServerDefaults.Area, "/Admin/Tenants", AuthServerDefaults.OperatorPolicy);

            // Every page of the area needs a tenant, except the error page. All of them are the server's (TenantEndpointMatcherPolicy).
            pages.Conventions.AddAreaFolderApplicationModelConvention(AuthServerDefaults.Area, "/", page =>
            {
                // The page's language, before model binding (ADR-0016): the user pages speak the tenant's languages, the console
                // English, and the error page reads nothing stored, since its error may be the database's. The logo has no text.
                if (page.ViewEnginePath.StartsWith("/Admin/", StringComparison.Ordinal))
                    page.Filters.Add(new PageLanguage.EnglishFilter());
                else if (!page.ViewEnginePath.StartsWith("/Branding/", StringComparison.Ordinal))
                    page.Filters.Add(new PageLanguage.Filter(fromRequestOnly: page.ViewEnginePath == "/Error"));

                if (page.ViewEnginePath == "/Error")
                {
                    page.EndpointMetadata.Add(TenantEndpointMetadata.AlsoOutsideTenants);
                    return;
                }

                page.EndpointMetadata.Add(TenantEndpointMetadata.Instance);
                page.Filters.Add(new TenantRequired.PageFilter());
            });
        });

        // Outside a tenant the server's endpoints step aside for the host app's routes; inside one, the app's routes don't answer.
        services.TryAddEnumerable(ServiceDescriptor.Singleton<MatcherPolicy, TenantEndpointMatcherPolicy>());

        services.TryAddScoped<ClientService>();
        services.TryAddScoped<ScopeService>();
        services.TryAddScoped<TenantService>();
        services.TryAddScoped<TenantSettingsService>();
        services.TryAddScoped<EmailTemplateService>();
        services.TryAddSingleton(provider => new ThemeCatalog(themes, provider.GetService<ILogger<ThemeCatalog>>()));
        services.TryAddScoped<EmailComposer>();
        services.TryAddScoped<ITenantPublicUrls, HttpTenantPublicUrls>();
        services.TryAddScoped<TenantLook>();
        services.TryAddScoped<SessionService>();
        services.TryAddScoped<ActionTokenService>();
        services.TryAddScoped<UserAdminService>();
        services.TryAddScoped<AccountService>();
        services.TryAddScoped<AuthenticatorService>();
        services.TryAddSingleton<AuthenticatorSetupKeys>();
        services.TryAddScoped<PasskeyService>();
        services.TryAddScoped<PasskeyCeremonies>();
        services.TryAddScoped<ConnectionService>();
        services.TryAddScoped<ExternalLoginService>();
        services.TryAddScoped<DirectoryService>();
        // Calls to tenants' identity providers (ADR-0030): the handler is under a key of AuthServer's own.
        services.TryAddKeyedSingleton<HttpMessageHandler>(
            UpstreamBackchannel.HandlerKey, (_, _) => PublicNetwork.CreateHandler(options.Connections.AllowPrivateNetworks));
        services.TryAddSingleton<UpstreamBackchannel>();
        services.TryAddSingleton<UpstreamMetadata>();
        services.TryAddScoped<UpstreamProvider>();
        services.TryAddScoped<SamlProvider>();
        services.TryAddScoped<LdapProvider>();
        services.Configure<LdapSettings>(ldap => ldap.Allowed =
            [.. options.Connections.Directories.Select(directory => new AllowedDirectory(directory.Tenant, directory.Host, directory.Port))]);
        services.TryAddScoped<UpstreamCallbackEndpoint>();
        // AuthServer's own counters (ADR-0023), never the app's rate limiting middleware or its options.
        services.TryAddSingleton<RateLimits>();
        services.TryAddScoped<RequestLimits>();
        services.TryAddSingleton<DecoyPassword>();
        services.AddHostedService(provider => provider.GetRequiredService<DecoyPassword>());
        services.TryAddSingleton<LinkEmailQueue>();
        services.AddHostedService<LinkEmailSender>();
        services.TryAddScoped<AuditService>();
        services.TryAddScoped<IAuditContext, HttpAuditContext>();
        services.TryAddScoped<AuditRetentionService>();
        services.AddHostedService<AuditSweeper>();
        services.TryAddScoped<TenantProvisioning>();
        services.TryAddTransient<StartupSeeder>();
        services.Configure<LifetimeSettings>(settings => SetLifetimes(settings, options));
        services.Configure<AuditSettings>(audit => audit.Retention = options.AuditRetention);
        services.Configure<ActionTokenSettings>(tokens =>
        {
            tokens.EmailVerificationLifetime = options.EmailVerificationLifetime;
            tokens.InvitationLifetime = options.InvitationLifetime;
            tokens.PasswordResetLifetime = options.PasswordResetLifetime;
            tokens.EmailChangeLifetime = options.EmailChangeLifetime;
            tokens.LinkRequestInterval = options.LinkRequestInterval;
        });

        if (string.IsNullOrWhiteSpace(options.Smtp.Host))
            services.TryAddSingleton<IEmailSender, LogEmailSender>();
        else
            services.TryAddSingleton<IEmailSender, SmtpEmailSender>();

        return services;
    }

    // ADR-0037. Bound one by one, strictly: a color's name mistyped would leave AuthServer's own color, with nobody told, and binding
    // the whole list hides what is wrong in it.
    private static IReadOnlyList<Theme> ReadThemes(IConfiguration configuration)
    {
        const string setting = $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.Themes)}";
        var options = new List<ThemeOptions>();
        foreach (var section in configuration.GetSection(nameof(AuthServerOptions.Themes)).GetChildren())
        {
            try
            {
                options.Add(section.Get<ThemeOptions>(binder => binder.ErrorOnUnknownConfiguration = true) ?? new ThemeOptions());
            }
            catch (InvalidOperationException exception)
            {
                throw new InvalidOperationException($"{setting}:{section.Key} can't be read: {exception.Message}", exception);
            }
        }

        var themes = options.Select(theme => theme.ToTheme()).ToList();
        List<string> problems =
        [
            .. options.Where(theme => theme.MissingDarkColors().Count > 0)
                .Select(theme => $"Theme '{theme.Name}', DarkColors: it needs {string.Join(", ", theme.MissingDarkColors())} too."),
        ];
        // Contrast against a color that nobody chose would only add noise.
        if (problems.Count == 0)
            problems.AddRange(ThemeCatalog.Problems(themes));
        return problems.Count == 0
            ? themes
            : throw new InvalidOperationException($"{setting} has problems:" + string.Concat(problems.Select(problem => $"{Environment.NewLine}- {problem}")));
    }

    private static void AddIdentity(IServiceCollection services)
    {
        // AuthServer's own password rules and hasher (ADR-0024), for its users alone. Before AddIdentityCore, which adds Identity's
        // only when there are none: those read IdentityOptions.Password, which is a host app's. An app that registered a check of its
        // own for User keeps it, next to this one.
        services.TryAddEnumerable(ServiceDescriptor.Scoped<IPasswordValidator<User>, PasswordRules>());
        services.TryAddScoped<IPasswordHasher<User>, UserPasswordHasher>();

        // AddIdentityCore rather than AddIdentity: AddIdentity would take over the app's default schemes.
        services.AddIdentityCore<User>(identity =>
            {
                identity.User.RequireUniqueEmail = true;
                identity.SignIn.RequireConfirmedEmail = true;
            })
            .AddClaimsPrincipalFactory<AuthServerUserClaimsPrincipalFactory>()
            // Identity's own TOTP check (ADR-0021), under AuthServer's name: Identity's default name is a host app's.
            .AddTokenProvider<AuthenticatorTokenProvider<User>>(AuthenticatorService.TokenProvider);

        // The sign-in manager by hand: Identity's AddSignInManager also registers its security stamp validators, unconditionally,
        // which would replace a host app's own. AuthServer resolves its sign-in manager and its stamp check by their own types.
        services.AddHttpContextAccessor();
        services.TryAddScoped<AuthServerSignInManager>();

        // No AddDefaultTokenProviders: emailed links are stored action tokens (ADR-0003), never Identity's stateless ones.

        // Named after the session scheme, so a host app's own security stamp settings and validator stay its own.
        services.TryAddScoped<SessionStampValidator>();
        services.Configure<SecurityStampValidatorOptions>(AuthServerDefaults.AuthenticationScheme, validator =>
        {
            // When the stamp check refreshes the session, keep which server-side session it is, and when and how the user signed in.
            validator.OnRefreshingPrincipal = context =>
            {
                var current = context.CurrentPrincipal?.Identity as ClaimsIdentity;
                var refreshed = context.NewPrincipal?.Identity as ClaimsIdentity;
                if (current is null || refreshed is null)
                    return Task.CompletedTask;

                // Every claim of each kind the refreshed principal lacks: amr has one claim per method (ADR-0021).
                var kept = current.FindAll(c => c.Type is ServerSessions.SessionIdClaim or Claims.AuthenticationTime
                    or Claims.AuthenticationMethodReference or ClaimTypes.AuthenticationMethod).ToList();
                var missing = kept.Select(c => c.Type).Where(type => !refreshed.HasClaim(c => c.Type == type)).ToHashSet(StringComparer.Ordinal);
                foreach (var claim in kept.Where(c => missing.Contains(c.Type)))
                    refreshed.AddClaim(new Claim(claim.Type, claim.Value, claim.ValueType));

                return Task.CompletedTask;
            };
        });
    }

    private static readonly LifetimeNames LifetimeSettingNames = new(
        $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.SessionLifetime)}",
        $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.SessionMaxLifetime)}",
        $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.AccessTokenLifetime)}",
        $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.RefreshTokenLifetime)}",
        $"{AuthServerOptions.SectionName}:{nameof(AuthServerOptions.RefreshTokenMaxLifetime)}");

    private static void SetLifetimes(LifetimeSettings settings, AuthServerOptions options)
    {
        settings.SessionIdle = options.SessionLifetime;
        settings.SessionMax = options.SessionMaxLifetime;
        settings.AccessToken = options.AccessTokenLifetime;
        settings.RefreshTokenIdle = options.RefreshTokenLifetime;
        settings.RefreshTokenMax = options.RefreshTokenMaxLifetime;
    }

    private static void AddSessionCookie(IServiceCollection services)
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
                // The session's row alone says when it ends, by its tenant's settings of the moment (ADR-0029). The cookie only has to
                // outlast it: it can't learn of a setting that changes later, and is worth nothing without a live row.
                cookie.ExpireTimeSpan = Lifetimes.HighestSession;
                cookie.SlidingExpiration = false;
                cookie.Events = new CookieAuthenticationEvents
                {
                    OnValidatePrincipal = async context =>
                    {
                        // A session belongs to the tenant it was opened in (ADR-0001). Its cookie's path already keeps
                        // browsers from sending it elsewhere; this refuses it if it arrives anyway.
                        var tenant = context.HttpContext.RequestServices.GetRequiredService<ITenantContext>().Current;
                        if (tenant is null || context.Principal?.FindFirst(AuthServerClaims.TenantId)?.Value != tenant.Id.ToString())
                        {
                            context.RejectPrincipal();
                            return;
                        }

                        // The session must still exist on the server (ADR-0002): ended there, the cookie stops working at once.
                        if (await ServerSessions.ValidateAsync(context) is not { } session)
                        {
                            context.RejectPrincipal();
                            await context.HttpContext.SignOutAsync(AuthServerDefaults.AuthenticationScheme);
                            return;
                        }

                        // A user who needs a second factor, by their tenant's requirement (ADR-0021) or their own (ADR-0028), has no
                        // session opened without one: those opened before it was required end at their next request.
                        if (MfaRequirement.AppliesTo(tenant, session.UserMfaRequired) && !AuthenticationMethods.IncludeSecondFactor(context.Principal))
                        {
                            await EndRefusedSessionAsync(context, SessionEndCauses.MfaRequired);
                            return;
                        }

                        // A second layer: ends the session when the security stamp changed (password change, sign out everywhere).
                        await context.HttpContext.RequestServices.GetRequiredService<SessionStampValidator>().ValidateAsync(context);
                    },
                    // Outside a tenant there is no sign-in page to send anyone to: the protected page is simply not there.
                    OnRedirectToLogin = context =>
                    {
                        // An app asked for a sign-in now, not one from before: a provider is asked for the same (ADR-0030).
                        if (context.Properties.GetParameter<bool>(AuthServerDefaults.FreshSignIn))
                            context.RedirectUri = QueryHelpers.AddQueryString(context.RedirectUri, AuthServerDefaults.FreshSignIn, "true");
                        return RedirectInsideTenant(context);
                    },
                    OnRedirectToAccessDenied = RedirectInsideTenant,
                };
            });
    }

    // The session is live (checked just before): it ends on the server, recorded, and its cookie goes.
    private static async Task EndRefusedSessionAsync(CookieValidatePrincipalContext context, string cause)
    {
        var services = context.HttpContext.RequestServices;
        if (ServerSessions.SessionId(context.Principal) is { } sessionId
            && Guid.TryParse(services.GetRequiredService<UserManager<User>>().GetUserId(context.Principal!), out var userId))
            await services.GetRequiredService<SessionService>().EndRefusedAsync(userId, sessionId, cause);

        context.RejectPrincipal();
        await context.HttpContext.SignOutAsync(AuthServerDefaults.AuthenticationScheme);
    }

    /// <summary>
    /// The step between the password and the second factor (ADR-0021): 5 minutes from the password, never sliding or persistent,
    /// under the tenant's path as the session cookie is. Only the second step's pages read it.
    /// </summary>
    private static void AddTwoFactorCookie(IServiceCollection services)
    {
        services.AddAuthentication()
            .AddCookie(AuthServerDefaults.TwoFactorScheme, cookie =>
            {
                cookie.Cookie.Name = ".AuthServer.TwoFactor";
                cookie.Cookie.HttpOnly = true;
                cookie.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                cookie.Cookie.SameSite = SameSiteMode.Lax;
                cookie.LoginPath = AuthServerDefaults.LoginPath;
                cookie.ExpireTimeSpan = AuthServerSignInManager.TwoFactorLifetime;
                cookie.SlidingExpiration = false;
                cookie.Events = new CookieAuthenticationEvents
                {
                    OnRedirectToLogin = RedirectInsideTenant,
                    OnRedirectToAccessDenied = RedirectInsideTenant,
                };
            });
    }

    private static Task RedirectInsideTenant(RedirectContext<CookieAuthenticationOptions> context)
    {
        if (TenantRequired.HasTenant(context.HttpContext))
            context.Response.Redirect(context.RedirectUri);
        else
            context.Response.StatusCode = StatusCodes.Status404NotFound;
        return Task.CompletedTask;
    }

    private static void AddOpenIddictServer(IServiceCollection services, AuthServerOptions options)
    {
        services.AddOpenIddict()
            .AddServer(server =>
            {
                server.SetAuthorizationEndpointUris("connect/authorize")
                    .SetTokenEndpointUris("connect/token")
                    .SetEndSessionEndpointUris("connect/logout")
                    .SetUserInfoEndpointUris("connect/userinfo")
                    // Handled by OpenIddict itself (ADR-0005): clients revoke their own tokens, API clients introspect.
                    .SetRevocationEndpointUris("connect/revoke")
                    .SetIntrospectionEndpointUris("connect/introspect");

                // An API introspects only its own access tokens, a client revokes only its own tokens, and revoking a refresh token
                // ends its grant (RFC 7009).
                server.AddEventHandler(AuthorizedParty.IntrospectionAudience.Descriptor)
                    .AddEventHandler(AuthorizedParty.RevocationPresenter.Descriptor)
                    .AddEventHandler(RevokeRefreshTokenGrant.RevokeAuthorization.Descriptor)
                    .AddEventHandler(RevokeRefreshTokenGrant.RevokeTokens.Descriptor)
                    .AddEventHandler(AuditRevocation.Descriptor)
                    // The tenant's languages in its discovery document (ADR-0016).
                    .AddEventHandler(UiLocalesSupported.Descriptor);

                // Client credentials for service clients only: their own permissions allow it, and no other client's do.
                server.AllowAuthorizationCodeFlow()
                    .AllowRefreshTokenFlow()
                    .AllowClientCredentialsFlow()
                    .RequireProofKeyForCodeExchange();

                server.RegisterScopes(Scopes.OpenId, Scopes.Email, Scopes.Profile, Scopes.OfflineAccess);
                server.RegisterScopes([.. AdminScopes.All]);

                // The token endpoint sets the tenant's own on each sign-in (ADR-0029), which wins over these.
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

        // No issuer is set: OpenIddict takes it from the request, whose PathBase holds the tenant's /t/{slug}.
        // The factory gives each tenant's requests options holding that tenant's signing keys (ADR-0001).
        services.TryAddSingleton<TenantServerOptions>();
        services.TryAddScoped<TenantSigningKeys>();
        services.Replace(ServiceDescriptor.Scoped<IOpenIddictServerFactory, TenantServerFactory>());
    }

    private static void AddCredentials(OpenIddictServerBuilder server, CredentialsOptions credentials)
    {
        switch (credentials.Mode)
        {
            case CredentialsMode.Development:
                server.AddDevelopmentEncryptionCertificate();
                break;

            case CredentialsMode.Ephemeral:
                // Tests only: AES, since an RSA key (4096 bits) takes seconds to make, at each start.
                server.AddEphemeralEncryptionKey(SecurityAlgorithms.Aes256KW);
                break;

            default:
                server.AddEncryptionCertificate(LoadCertificate(credentials.Encryption));
                break;
        }

        // Tenants sign with their own keys. OpenIddict still wants a default signing key: this one is never published,
        // and nothing is signed without a tenant. An elliptic curve key, since an RSA one takes seconds to make, at each start.
        server.AddEphemeralSigningKey(SecurityAlgorithms.EcdsaSha256);
    }

    private static X509Certificate2 LoadCertificate(CertificateOptions? certificate)
    {
        if (string.IsNullOrWhiteSpace(certificate?.Path))
            throw new InvalidOperationException(
                "AuthServer:Credentials:Encryption:Path is not configured. Provide an encryption certificate, " +
                "or set AuthServer:Credentials:Mode to Development on a developer machine.");

        return X509CertificateLoader.LoadPkcs12FromFile(certificate.Path, certificate.Password);
    }
}
