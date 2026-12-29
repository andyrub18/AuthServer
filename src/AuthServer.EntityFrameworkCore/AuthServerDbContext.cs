using System.Linq.Expressions;
using System.Reflection;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Directories;
using AuthServer.Core.Email;
using AuthServer.Core.Keys;
using AuthServer.Core.Localization;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.DataProtection.EntityFrameworkCore;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace AuthServer.EntityFrameworkCore;

/// <summary>
/// Tenants, users (ASP.NET Core Identity, without roles), their sessions and emailed links, OpenID Connect data (OpenIddict) and
/// signing keys, in their own schema
/// so the server can share a database with the app that hosts it.
/// </summary>
/// <remarks>
/// Every row but the tenants' belongs to a tenant (<see cref="ITenantOwned"/>). Queries see only the current tenant's rows,
/// and saving stamps or checks the current tenant. Row-level security enforces the same rules in PostgreSQL (ADR-0001).
/// </remarks>
public sealed class AuthServerDbContext(DbContextOptions<AuthServerDbContext> options, ITenantContext tenantContext)
    : IdentityUserContext<User, Guid, UserClaim, UserLogin, UserToken>(options), IDataProtectionKeyContext
{
    public const string Schema = "auth";

    public const string MigrationsHistoryTable = "__ef_migrations_history";

    /// <summary>The query filter on the current tenant, which every tenant-owned entity has (ADR-0001).</summary>
    public const string TenantFilter = "Tenant";

    /// <summary>The query filter that hides erased users (ADR-0007). A query that must see them ignores this filter, and only this one.</summary>
    public const string ErasedUsersFilter = "ErasedUsers";

    // WebAuthn's longest credential id.
    private const int MaxCredentialIdLength = 1023;

    /// <summary>AuthServer makes these ids itself, much shorter (ADR-0034).</summary>
    private const int MaxRequestIdLength = 100;

    private static readonly PropertyInfo CurrentTenantIdProperty =
        typeof(AuthServerDbContext).GetProperty(nameof(CurrentTenantId), BindingFlags.Instance | BindingFlags.NonPublic)!;

    public DbSet<Tenant> Tenants => Set<Tenant>();

    public DbSet<SigningKey> SigningKeys => Set<SigningKey>();

    public DbSet<DataProtectionKey> DataProtectionKeys => Set<DataProtectionKey>();

    public DbSet<Session> Sessions => Set<Session>();

    public DbSet<ActionToken> ActionTokens => Set<ActionToken>();

    public DbSet<AuditEvent> AuditEvents => Set<AuditEvent>();

    public DbSet<TenantLogo> TenantLogos => Set<TenantLogo>();

    public DbSet<EmailTemplate> EmailTemplates => Set<EmailTemplate>();

    // Not UserPasskeys: Identity's context has a set of that name for its own entity, which the model leaves out (schema version 1).
    public DbSet<Passkey> Passkeys => Set<Passkey>();

    public DbSet<Connection> Connections => Set<Connection>();

    public DbSet<ConnectionDomain> ConnectionDomains => Set<ConnectionDomain>();

    public DbSet<ExternalLogin> ExternalLogins => Set<ExternalLogin>();

    public DbSet<AnsweredRequest> AnsweredRequests => Set<AnsweredRequest>();

    public DbSet<DirectoryAttempt> DirectoryAttempts => Set<DirectoryAttempt>();

    public DbSet<DirectoryLink> DirectoryLinks => Set<DirectoryLink>();

    /// <summary>The tenant the query filters and the connection's row-level security setting use. None matches no row.</summary>
    internal Guid? CurrentTenantId => tenantContext.Current?.Id;

    protected override void OnConfiguring(DbContextOptionsBuilder optionsBuilder)
    {
        optionsBuilder.UseSnakeCaseNamingConvention();

        // Every tenant-owned entity is filtered, so a required parent being "filtered out" is the point, not a mistake.
        optionsBuilder.ConfigureWarnings(warnings => warnings.Ignore(CoreEventId.PossibleIncorrectRequiredNavigationWithQueryFilterInteractionWarning));
    }

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);
        builder.UseOpenIddict<AuthServerApplication, AuthServerAuthorization, AuthServerScope, AuthServerToken, Guid>();

        builder.HasDefaultSchema(Schema);

        builder.Entity<Tenant>(tenant =>
        {
            tenant.ToTable("tenants");
            tenant.Property(t => t.Slug).HasMaxLength(63);
            tenant.HasIndex(t => t.Slug).IsUnique();
            tenant.Property(t => t.DisplayName).HasMaxLength(TenantService.MaxDisplayNameLength);
            tenant.Property(t => t.Status).HasConversion<string>().HasMaxLength(20);
            tenant.Property(t => t.SignUp).HasConversion<string>().HasMaxLength(20);
            tenant.Property(t => t.Mfa).HasConversion<string>().HasMaxLength(20);
            // ADR-0016: existing tenants start with English alone. TenantSettingsService checks the values.
            tenant.Property(t => t.Languages).HasColumnType("text[]").HasDefaultValueSql("'{en}'::text[]");
            tenant.Property(t => t.DefaultLanguage).HasColumnType("text").HasDefaultValue(Languages.English);
            tenant.Property(t => t.AccentColor).HasColumnType("text");
            // ADR-0037: a name in the server's configuration, which TenantService checks.
            tenant.Property(t => t.Theme).HasMaxLength(63);
            tenant.Property(t => t.EmailSenderName).HasColumnType("text");
            // ADR-0029: null follows the server's settings.
            tenant.ComplexProperty(t => t.Lifetimes, lifetimes =>
            {
                lifetimes.Property(l => l.SessionIdle).HasColumnName("session_idle");
                lifetimes.Property(l => l.SessionMax).HasColumnName("session_max");
                lifetimes.Property(l => l.AccessToken).HasColumnName("access_token_lifetime");
                lifetimes.Property(l => l.RefreshTokenIdle).HasColumnName("refresh_token_idle");
                lifetimes.Property(l => l.RefreshTokenMax).HasColumnName("refresh_token_max");
            });
        });

        builder.Entity<TenantLogo>(logo =>
        {
            logo.ToTable("tenant_logos");
            logo.HasIndex(l => l.TenantId).IsUnique();
            logo.Property(l => l.ContentType).HasMaxLength(20);
            logo.Property(l => l.ContentHash).HasMaxLength(64);
        });

        builder.Entity<EmailTemplate>(template =>
        {
            template.ToTable("email_templates");
            template.HasIndex(t => new { t.TenantId, t.Message, t.Language }).IsUnique();
            template.Property(t => t.Message).HasMaxLength(40);
            template.Property(t => t.Language).HasMaxLength(UserAdminService.MaxLanguageLength);
            template.Property(t => t.Subject).HasMaxLength(EmailTemplateRules.MaxSubjectLength);
            template.Property(t => t.Body).HasMaxLength(EmailTemplateRules.MaxBodyLength);
        });

        builder.Entity<User>(user =>
        {
            user.ToTable("users");
            user.Property(u => u.FirstName).HasMaxLength(100);
            user.Property(u => u.LastName).HasMaxLength(100);
            user.Property(u => u.Language).HasMaxLength(UserAdminService.MaxLanguageLength);
            user.Ignore(u => u.Status);

            // An erased user's row only holds their id (ADR-0007): every query, Identity's included, answers as if they don't exist.
            user.HasQueryFilter(ErasedUsersFilter, u => u.DeletedAt == null);

            // Identity makes user names unique across the whole database; here they're unique within a tenant.
            ReplaceUniqueIndex(user.Metadata, nameof(User.NormalizedUserName));
            user.HasIndex(u => new { u.TenantId, u.NormalizedUserName }).IsUnique();
            ReplaceUniqueIndex(user.Metadata, nameof(User.NormalizedEmail));
            user.HasIndex(u => new { u.TenantId, u.NormalizedEmail }).IsUnique();
        });
        builder.Entity<UserClaim>().ToTable("user_claims");
        builder.Entity<UserLogin>().ToTable("user_logins");
        builder.Entity<UserToken>().ToTable("user_tokens");

        // ADR-0026: AuthServer's own table. Identity's needs its schema version 3, an app-wide option that is a host app's.
        builder.Entity<Passkey>(passkey =>
        {
            passkey.ToTable("user_passkeys");
            passkey.HasOne<User>().WithMany().HasForeignKey(p => p.UserId).OnDelete(DeleteBehavior.Cascade);
            passkey.HasIndex(p => new { p.TenantId, p.CredentialId }).IsUnique();
            passkey.Property(p => p.CredentialId).HasMaxLength(MaxCredentialIdLength);
            passkey.Property(p => p.Name).HasMaxLength(PasskeyService.MaxNameLength);
            passkey.Property(p => p.Transports).HasColumnType("text[]");
        });

        builder.Entity<Connection>(connection =>
        {
            // ADR-0034, ADR-0035: each kind has its own settings, whole, and none of the others'. "IS NOT NULL" is said: a check that comes out
            // null passes.
            connection.ToTable("connections", table => table.HasCheckConstraint("ck_connections_kind_settings", """
                CASE kind
                    WHEN 'Saml' THEN issuer IS NOT NULL AND client_id IS NULL AND protected_secret IS NULL
                        AND sign_in_url IS NOT NULL AND certificates IS NOT NULL AND cardinality(certificates) > 0
                        AND num_nonnulls(host, port, base_dn, directory_type, max_wrong_passwords) = 0
                    WHEN 'Ldap' THEN issuer IS NULL AND client_id IS NOT NULL AND protected_secret IS NOT NULL
                        AND sign_in_url IS NULL AND subject_attribute IS NULL AND (certificates IS NULL OR cardinality(certificates) > 0)
                        AND num_nulls(host, port, base_dn, directory_type, max_wrong_passwords) = 0 AND NOT trusts_second_factor
                    ELSE issuer IS NOT NULL AND client_id IS NOT NULL AND protected_secret IS NOT NULL
                        AND sign_in_url IS NULL AND certificates IS NULL AND subject_attribute IS NULL
                        AND num_nonnulls(host, port, base_dn, directory_type, max_wrong_passwords) = 0
                END
                """));
            connection.Property(c => c.Kind).HasConversion<string>().HasMaxLength(20);
            connection.Property(c => c.Name).HasMaxLength(ConnectionService.MaxNameLength);
            connection.Property(c => c.Issuer).HasMaxLength(ConnectionService.MaxIssuerLength);
            connection.Property(c => c.ClientId).HasMaxLength(ConnectionService.MaxClientIdLength);
            connection.Property(c => c.SignInUrl).HasMaxLength(ConnectionService.MaxSignInUrlLength);
            connection.Property(c => c.Certificates).HasColumnType("text[]");
            connection.Property(c => c.SubjectAttribute).HasMaxLength(ConnectionService.MaxSubjectAttributeLength);
            connection.Property(c => c.Host).HasMaxLength(ConnectionService.MaxHostLength);
            connection.Property(c => c.BaseDn).HasMaxLength(ConnectionService.MaxBaseDnLength);
            connection.Property(c => c.DirectoryType).HasConversion<string>().HasMaxLength(20);
            connection.HasMany(c => c.Domains).WithOne().HasForeignKey(d => d.ConnectionId).OnDelete(DeleteBehavior.Cascade);
        });
        builder.Entity<ConnectionDomain>(domain =>
        {
            domain.ToTable("connection_domains");
            // The entity makes its id: a domain added to a stored connection is new, not one that changed.
            domain.Property(d => d.Id).ValueGeneratedNever();
            domain.Property(d => d.Domain).HasMaxLength(EmailDomain.MaxLength);
            domain.HasIndex(d => new { d.TenantId, d.Domain }).IsUnique();
        });

        // ADR-0030: AuthServer's own table. The key of Identity's user_logins is unique for the whole server.
        builder.Entity<ExternalLogin>(login =>
        {
            login.ToTable("external_logins");
            login.HasOne<Connection>().WithMany().HasForeignKey(l => l.ConnectionId).OnDelete(DeleteBehavior.Cascade);
            login.HasOne<User>().WithMany().HasForeignKey(l => l.UserId).OnDelete(DeleteBehavior.Cascade);
            login.Property(l => l.Subject).HasMaxLength(ExternalLoginService.MaxSubjectLength);
            login.HasIndex(l => new { l.TenantId, l.ConnectionId, l.Subject }).IsUnique();
            login.HasIndex(l => new { l.TenantId, l.ConnectionId, l.UserId }).IsUnique();
        });

        // ADR-0034: one row for each SAML request that was answered. The key is what refuses a second answer.
        builder.Entity<AnsweredRequest>(request =>
        {
            request.ToTable("answered_requests");
            request.HasKey(r => new { r.TenantId, r.RequestId });
            request.Property(r => r.RequestId).HasMaxLength(MaxRequestIdLength);
            request.HasIndex(r => new { r.TenantId, r.ForgetAt });
        });

        // ADR-0035: one row for each person whose directory password was wrong lately. The key makes attempts at once queue.
        builder.Entity<DirectoryAttempt>(attempt =>
        {
            attempt.ToTable("directory_attempts");
            attempt.HasKey(a => new { a.TenantId, a.ConnectionId, a.Subject });
            attempt.HasOne<Connection>().WithMany().HasForeignKey(a => a.ConnectionId).OnDelete(DeleteBehavior.Cascade);
            attempt.Property(a => a.Subject).HasMaxLength(ExternalLoginService.MaxSubjectLength);
            attempt.HasIndex(a => new { a.TenantId, a.LastAt });
        });

        // ADR-0032: one row a user at most. Deleting the client leaves its users, for the next directory to take over.
        builder.Entity<DirectoryLink>(link =>
        {
            link.ToTable("directory_links");
            link.HasKey(l => l.UserId);
            link.Property(l => l.UserId).ValueGeneratedNever();
            link.HasOne<User>().WithOne().HasForeignKey<DirectoryLink>(l => l.UserId).OnDelete(DeleteBehavior.Cascade);
            link.HasOne<AuthServerApplication>().WithMany().HasForeignKey(l => l.ClientId).OnDelete(DeleteBehavior.SetNull);
            link.Property(l => l.UserName).HasMaxLength(DirectoryService.MaxUserNameLength);
            // Identity normalizes to Unicode's composed form, which is longer for a few characters, never more than three times.
            link.Property(l => l.NormalizedUserName).HasMaxLength(3 * DirectoryService.MaxUserNameLength);
            link.Property(l => l.ExternalId).HasMaxLength(DirectoryService.MaxExternalIdLength);
            link.HasIndex(l => new { l.TenantId, l.NormalizedUserName }).IsUnique();
            link.HasIndex(l => new { l.ClientId, l.ExternalId });
        });

        builder.Entity<AuthServerApplication>(application =>
        {
            application.ToTable("openiddict_applications");
            ReplaceUniqueIndex(application.Metadata, nameof(AuthServerApplication.ClientId));
            application.HasIndex(a => new { a.TenantId, a.ClientId }).IsUnique();
        });
        builder.Entity<AuthServerAuthorization>().ToTable("openiddict_authorizations");
        builder.Entity<AuthServerScope>(scope =>
        {
            scope.ToTable("openiddict_scopes");
            ReplaceUniqueIndex(scope.Metadata, nameof(AuthServerScope.Name));
            scope.HasIndex(s => new { s.TenantId, s.Name }).IsUnique();
        });
        builder.Entity<AuthServerToken>().ToTable("openiddict_tokens");

        builder.Entity<SigningKey>(key =>
        {
            key.ToTable("signing_keys");
            key.Property(k => k.Algorithm).HasMaxLength(20);
        });

        builder.Entity<DataProtectionKey>().ToTable("data_protection_keys");

        builder.Entity<Session>(session =>
        {
            session.ToTable("sessions");
            session.HasOne<User>().WithMany().HasForeignKey(s => s.UserId).OnDelete(DeleteBehavior.Cascade);
            session.HasIndex(s => new { s.TenantId, s.UserId });
        });

        builder.Entity<ActionToken>(token =>
        {
            token.ToTable("action_tokens");
            token.HasOne<User>().WithMany().HasForeignKey(t => t.UserId).OnDelete(DeleteBehavior.Cascade);
            token.Property(t => t.Purpose).HasConversion<string>().HasMaxLength(40);
            token.Property(t => t.TokenHash).HasMaxLength(32);
            token.Property(t => t.ClientId).HasMaxLength(100);
            token.HasIndex(t => new { t.TenantId, t.TokenHash }).IsUnique();
            token.HasIndex(t => new { t.TenantId, t.UserId });
        });

        // Append-only (ADR-0006): no foreign key to users or clients, whose deletion would otherwise reach the events. The migration
        // adds the triggers that refuse updates and deletes, but for the retention sweep's.
        builder.Entity<AuditEvent>(audit =>
        {
            audit.ToTable("audit_events");
            audit.Property(e => e.Action).HasMaxLength(64);
            audit.Property(e => e.Outcome).HasMaxLength(16);
            audit.Property(e => e.Reason).HasMaxLength(64);
            audit.Property(e => e.ActorType).HasMaxLength(16);
            audit.Property(e => e.ActorId).HasMaxLength(100);
            audit.Property(e => e.SubjectType).HasMaxLength(16);
            audit.Property(e => e.SubjectId).HasMaxLength(200);
            audit.Property(e => e.ClientId).HasMaxLength(100);
            audit.Property(e => e.Data).HasColumnType("jsonb");
            audit.HasIndex(e => new { e.TenantId, e.Id });
            audit.HasIndex(e => new { e.TenantId, e.SubjectType, e.SubjectId, e.Id });
        });

        foreach (var entityType in builder.Model.GetEntityTypes().Where(type => typeof(ITenantOwned).IsAssignableFrom(type.ClrType)).ToList())
        {
            var entity = builder.Entity(entityType.ClrType);
            entity.HasOne(typeof(Tenant)).WithMany().HasForeignKey(nameof(ITenantOwned.TenantId)).OnDelete(DeleteBehavior.Restrict);
            entity.HasQueryFilter(TenantFilter, CurrentTenantFilter(entityType.ClrType));
        }
    }

    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        StampTenant();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        StampTenant();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    /// <summary>New rows get the current tenant; changed and deleted rows must already be the current tenant's.</summary>
    private void StampTenant()
    {
        foreach (var entry in ChangeTracker.Entries<ITenantOwned>())
        {
            if (entry.State is EntityState.Unchanged or EntityState.Detached)
                continue;

            var current = CurrentTenantId ?? throw new InvalidOperationException(
                $"Cannot save a {entry.Metadata.ClrType.Name} without a current tenant.");
            var tenantId = entry.Property(nameof(ITenantOwned.TenantId));

            if (entry.State == EntityState.Added && (Guid)tenantId.CurrentValue! == Guid.Empty)
                tenantId.CurrentValue = current;
            else if ((Guid)tenantId.CurrentValue! != current || (entry.State != EntityState.Added && (Guid)tenantId.OriginalValue! != current))
                throw new InvalidOperationException($"Cannot save a {entry.Metadata.ClrType.Name} of another tenant.");
        }
    }

    /// <summary><c>row => (Guid?)row.TenantId == this.CurrentTenantId</c>, which EF Core evaluates for each query.</summary>
    private LambdaExpression CurrentTenantFilter(Type type)
    {
        var row = Expression.Parameter(type, "row");
        var rowTenant = Expression.Convert(Expression.Property(row, nameof(ITenantOwned.TenantId)), typeof(Guid?));
        var currentTenant = Expression.Property(Expression.Constant(this), CurrentTenantIdProperty);
        return Expression.Lambda(Expression.Equal(rowTenant, currentTenant), row);
    }

    private static void ReplaceUniqueIndex(Microsoft.EntityFrameworkCore.Metadata.IMutableEntityType entity, string propertyName)
    {
        var index = entity.GetIndexes().Single(index => index.Properties is [var property] && property.Name == propertyName);
        entity.RemoveIndex(index);
    }
}
