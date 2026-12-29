using System.Runtime.CompilerServices;
using System.Text.Json;
using System.Text.Json.Serialization;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.AspNetCore.Upstream;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Connections;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;

namespace AuthServer.AspNetCore.AdminApi;

/// <param name="Id">A given id, for imports: it becomes the user's <c>sub</c>. Null: the server picks one.</param>
/// <param name="MfaRequired">The user needs a second factor, whatever the tenant's <c>mfa</c> (ADR-0028).</param>
internal sealed record CreateUserRequest(
    string Email, string? FirstName = null, string? LastName = null, string? Language = null, Guid? Id = null, bool MfaRequired = false);

/// <summary>An exact lookup by email, in the body so the address never travels in a URL.</summary>
internal sealed record UserLookupRequest(string Email);

/// <summary>A user as the admin API shows them. AuthServer's own administrator flag isn't part of it: it never leaves the server.</summary>
/// <param name="MfaEnabled">The user has an authenticator app (ADR-0021). A passkey doesn't count here (ADR-0026).</param>
/// <param name="MfaRequired">
/// The user's own requirement of a second factor (ADR-0028): what a client can write, not the result with the tenant's <c>mfa</c>.
/// </param>
internal sealed record UserResponse(
    Guid Id,
    string Email,
    bool EmailVerified,
    string FirstName,
    string LastName,
    string? Language,
    UserStatus Status,
    DateTimeOffset CreatedAt,
    DateTimeOffset? DisabledAt,
    bool MfaEnabled,
    bool MfaRequired,
    int PasskeyCount)
{
    /// <param name="user">The user.</param>
    /// <param name="passkeyCount">How many passkeys they have (ADR-0026): <see cref="PasskeyService.CountAsync(User, CancellationToken)"/>.</param>
    public static UserResponse From(User user, int passkeyCount) => new(
        user.Id,
        user.Email ?? string.Empty,
        user.EmailConfirmed,
        user.FirstName,
        user.LastName,
        user.Language,
        user.Status,
        user.CreatedAt,
        user.DisabledAt,
        user.TwoFactorEnabled,
        user.MfaRequired,
        passkeyCount);
}

internal sealed record SessionResponse(
    Guid Id, DateTimeOffset CreatedAt, DateTimeOffset LastSeenAt, DateTimeOffset ExpiresAt, IReadOnlyList<string> AuthenticationMethods)
{
    /// <param name="session">The session.</param>
    /// <param name="end">When it ends unless it's used before, by the tenant's settings of now (ADR-0029).</param>
    public static SessionResponse From(Session session, DateTimeOffset end) =>
        new(session.Id, session.CreatedAt, session.LastSeenAt, end, session.AuthenticationMethods);
}

/// <summary>A list, in an object so it can gain paging members later without breaking anyone.</summary>
internal sealed record ItemsResponse<T>(IReadOnlyList<T> Items);

/// <param name="Next">The <c>cursor</c> for the next page; null on the last one.</param>
internal sealed record PageResponse<T>(IReadOnlyList<T> Items, Guid? Next);

/// <summary>
/// A JSON merge patch body (RFC 7396, ADR-0007): a member present replaces the value, <c>null</c> included; a member absent leaves it.
/// Each property's setter records that its member was present, as the serializer sets only the members it reads.
/// </summary>
internal abstract class MergePatch
{
    private readonly HashSet<string> _present = new(StringComparer.Ordinal);

    /// <summary>Whether the body had the member of the property <paramref name="property"/> (its C# name).</summary>
    public bool Has(string property) => _present.Contains(property);

    protected T Present<T>(T value, [CallerMemberName] string property = "")
    {
        _present.Add(property);
        return value;
    }
}

/// <summary>Terms in the body, never in the URL: a term is often an email address (CLAUDE.md, rule 7).</summary>
/// <param name="Query">Matched anywhere in the email address, the first name or the last name, ignoring case.</param>
/// <param name="Cursor">The previous page's <c>next</c>.</param>
internal sealed record UserSearchRequest(string? Query = null, UserStatus? Status = null, Guid? Cursor = null, int? Limit = null);

/// <summary>
/// A user's changes. <c>null</c> clears a name or the language; the email address and the requirement of a second factor can't be
/// cleared.
/// </summary>
internal sealed class UserPatchRequest : MergePatch
{
    public string? Email { get; set => field = Present(value); }

    public string? FirstName { get; set => field = Present(value); }

    public string? LastName { get; set => field = Present(value); }

    public string? Language { get; set => field = Present(value); }

    /// <summary>The user's own requirement of a second factor (ADR-0028).</summary>
    public bool? MfaRequired { get; set => field = Present(value); }
}

/// <param name="Scopes">API scopes the client may ask for. Never an admin scope: the console grants those (ADR-0007).</param>
internal sealed record CreateClientRequest(
    string ClientId,
    string DisplayName,
    ClientType Type,
    IReadOnlyList<string>? RedirectUris = null,
    IReadOnlyList<string>? PostLogoutRedirectUris = null,
    string? HomeUri = null,
    IReadOnlyList<string>? Scopes = null);

/// <summary>A client's changes. The client id and type are fixed. <c>null</c> clears the home URL; lists are replaced whole.</summary>
internal sealed class ClientPatchRequest : MergePatch
{
    public string? DisplayName { get; set => field = Present(value); }

    public IReadOnlyList<string>? RedirectUris { get; set => field = Present(value); }

    public IReadOnlyList<string>? PostLogoutRedirectUris { get; set => field = Present(value); }

    public string? HomeUri { get; set => field = Present(value); }

    public IReadOnlyList<string>? Scopes { get; set => field = Present(value); }
}

/// <summary>A client as the admin API shows it. Its secret only in the answer that made it, shown once.</summary>
/// <param name="Id">OpenIddict's id, used in paths: a client id may hold characters awkward in a path.</param>
internal sealed record ClientResponse(
    string Id,
    string ClientId,
    string? DisplayName,
    ClientType Type,
    IReadOnlyList<string> RedirectUris,
    IReadOnlyList<string> PostLogoutRedirectUris,
    string? HomeUri,
    IReadOnlyList<string> Scopes,
    [property: JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientSecret = null)
{
    public static ClientResponse From(ClientDetails client, string? secret = null) => new(
        client.Id,
        client.ClientId,
        client.DisplayName,
        client.Type,
        client.RedirectUris,
        client.PostLogoutRedirectUris,
        client.HomeUri,
        client.ApiScopes,
        secret);
}

/// <param name="Resources">The APIs (audiences) its tokens are for; without them, the scope's name.</param>
internal sealed record CreateScopeRequest(
    string Name, string? DisplayName = null, string? Description = null, IReadOnlyList<string>? Resources = null);

/// <summary>An API scope's changes. The name is fixed. <c>null</c> clears the display name or description.</summary>
internal sealed class ScopePatchRequest : MergePatch
{
    public string? DisplayName { get; set => field = Present(value); }

    public string? Description { get; set => field = Present(value); }

    public IReadOnlyList<string>? Resources { get; set => field = Present(value); }
}

internal sealed record ScopeResponse(string Id, string Name, string? DisplayName, string? Description, IReadOnlyList<string> Resources)
{
    public static ScopeResponse From(ScopeDetails scope) => new(scope.Id, scope.Name, scope.DisplayName, scope.Description, scope.Resources);
}

/// <param name="Kind"><c>entra</c>, <c>google</c>, <c>oidc</c> (ADR-0030), <c>saml</c> (ADR-0034) or <c>ldap</c> (ADR-0035).</param>
/// <param name="Domains">The email domains the provider answers for.</param>
/// <param name="ClientId">For the first three alone, as the secret.</param>
/// <param name="ClientSecret">The provider's. No answer ever holds it.</param>
/// <param name="DirectoryId">Entra ID's directory (tenant) id, for that kind alone.</param>
/// <param name="Issuer">The provider's address for <c>oidc</c>, its entity id for <c>saml</c>.</param>
/// <param name="Metadata">For <c>saml</c> alone: the provider's document, instead of the issuer and the next two.</param>
/// <param name="Certificates">Each as PEM or base64. For <c>ldap</c>, the authorities of the directory's server, when the system doesn't trust them.</param>
/// <param name="Host">For <c>ldap</c> alone, as those down to <paramref name="MaxWrongPasswords"/>. One that the operator allows, with its port.</param>
/// <param name="AccountPassword">The service account's. No answer ever holds it.</param>
internal sealed record CreateConnectionRequest(
    ConnectionKind Kind,
    string Name,
    IReadOnlyList<string> Domains,
    string? ClientId = null,
    string? ClientSecret = null,
    string? DirectoryId = null,
    string? Issuer = null,
    string? Metadata = null,
    string? SignInUrl = null,
    IReadOnlyList<string>? Certificates = null,
    string? SubjectAttribute = null,
    string? Host = null,
    int? Port = null,
    string? AccountName = null,
    string? AccountPassword = null,
    string? BaseDn = null,
    LdapDirectoryType? DirectoryType = null,
    int? MaxWrongPasswords = null,
    bool CreateUsers = false,
    bool Required = false,
    bool TrustsSecondFactor = false,
    bool Enabled = true)
{
    /// <summary>Null when none of it was sent, for a kind that has none.</summary>
    public LdapInput? ToLdap() =>
        Kind is ConnectionKind.Ldap || (Host ?? AccountName ?? AccountPassword ?? BaseDn) is not null || (Port ?? MaxWrongPasswords) is not null
            || DirectoryType is not null
            ? new LdapInput(
                Host, AccountName, AccountPassword, BaseDn, DirectoryType, Port ?? LdapSettings.DefaultPort,
                MaxWrongPasswords ?? LdapSettings.DefaultMaxWrongPasswords)
            : null;

    /// <summary>Without the secrets: a record's own text would hold them.</summary>
    public override string ToString() => nameof(CreateConnectionRequest);
}

/// <summary>
/// A connection's changes. The kind, the issuer, the subject attribute, a directory's base and its type are fixed; the domains and the
/// certificates are replaced whole; nothing can be cleared. A directory's host, port and certificates change only with its account's password
/// (ADR-0036).
/// </summary>
internal sealed class ConnectionPatchRequest : MergePatch
{
    public string? Name { get; set => field = Present(value); }

    public string? ClientId { get; set => field = Present(value); }

    public string? ClientSecret { get; set => field = Present(value); }

    /// <summary>The provider's metadata document, instead of the next two: from the same provider.</summary>
    public string? Metadata { get; set => field = Present(value); }

    public string? SignInUrl { get; set => field = Present(value); }

    public IReadOnlyList<string>? Certificates { get; set => field = Present(value); }

    public string? Host { get; set => field = Present(value); }

    public int? Port { get; set => field = Present(value); }

    public string? AccountName { get; set => field = Present(value); }

    public string? AccountPassword { get; set => field = Present(value); }

    public int? MaxWrongPasswords { get; set => field = Present(value); }

    public IReadOnlyList<string>? Domains { get; set => field = Present(value); }

    public bool? CreateUsers { get; set => field = Present(value); }

    public bool? Required { get; set => field = Present(value); }

    public bool? TrustsSecondFactor { get; set => field = Present(value); }

    public bool? Enabled { get; set => field = Present(value); }

    /// <summary>What a directory's connection alone has; null when none of it was sent.</summary>
    public LdapChanges? ToLdap() =>
        (Host ?? AccountName ?? AccountPassword) is not null || (Port ?? MaxWrongPasswords) is not null
            ? new LdapChanges(Host, Port, AccountName, AccountPassword, MaxWrongPasswords)
            : null;

    /// <summary>The members sent as <c>null</c>, by their JSON names.</summary>
    public IReadOnlyList<string> Cleared() =>
    [
        .. new (string Property, object? Value)[]
        {
            (nameof(Name), Name), (nameof(ClientId), ClientId), (nameof(ClientSecret), ClientSecret), (nameof(Domains), Domains),
            (nameof(Host), Host), (nameof(Port), Port), (nameof(AccountName), AccountName), (nameof(AccountPassword), AccountPassword),
            (nameof(MaxWrongPasswords), MaxWrongPasswords),
            (nameof(Metadata), Metadata), (nameof(SignInUrl), SignInUrl), (nameof(Certificates), Certificates),
            (nameof(CreateUsers), CreateUsers), (nameof(Required), Required), (nameof(TrustsSecondFactor), TrustsSecondFactor),
            (nameof(Enabled), Enabled),
        }
        .Where(member => Has(member.Property) && member.Value is null)
        .Select(member => JsonNamingPolicy.CamelCase.ConvertName(member.Property)),
    ];
}

/// <summary>A connection as the admin API shows it, without its secret.</summary>
/// <param name="Issuer">Null for <c>ldap</c>.</param>
/// <param name="ClientId">Null for <c>saml</c> and <c>ldap</c>.</param>
/// <param name="RedirectUri">What to register at the provider, as this request reaches the server; null for <c>saml</c> and <c>ldap</c>.</param>
/// <param name="SignInUrl">For <c>saml</c> alone, as <paramref name="SubjectAttribute"/>, <paramref name="EntityId"/> and <paramref name="AcsUrl"/>.</param>
/// <param name="Certificates">For <c>saml</c> and <c>ldap</c>.</param>
/// <param name="EntityId">With <paramref name="AcsUrl"/>, what to register at the provider. AuthServer's metadata document is at this address.</param>
internal sealed record ConnectionResponse(
    Guid Id,
    ConnectionKind Kind,
    string Name,
    string? Issuer,
    string? ClientId,
    IReadOnlyList<string> Domains,
    bool CreateUsers,
    bool Required,
    bool TrustsSecondFactor,
    bool Enabled,
    string? RedirectUri,
    string? SignInUrl,
    IReadOnlyList<CertificateResponse>? Certificates,
    string? SubjectAttribute,
    string? EntityId,
    string? AcsUrl,
    string? Host,
    int? Port,
    string? AccountName,
    string? BaseDn,
    LdapDirectoryType? DirectoryType,
    int? MaxWrongPasswords,
    DateTimeOffset CreatedAt,
    DateTimeOffset UpdatedAt)
{
    public static ConnectionResponse From(ConnectionDetails connection, string? redirectUri, SamlAddresses? saml) => new(
        connection.Id,
        connection.Kind,
        connection.Name,
        connection.Issuer,
        connection.Ldap is null ? connection.ClientId : null,
        connection.Domains,
        connection.CreateUsers,
        connection.Required,
        connection.TrustsSecondFactor,
        connection.Enabled,
        redirectUri,
        connection.SignInUrl,
        saml is null && connection.Ldap is null ? null : [.. connection.Certificates.Select(ProviderCertificate.From).Select(its => new CertificateResponse(its.Thumbprint, its.EndsAt))],
        connection.SubjectAttribute,
        saml?.EntityId,
        saml?.AcsUrl,
        connection.Ldap?.Host,
        connection.Ldap?.Port,
        connection.Ldap is null ? null : connection.ClientId,
        connection.Ldap?.BaseDn,
        connection.Ldap?.DirectoryType,
        connection.Ldap?.MaxWrongPasswords,
        connection.CreatedAt,
        connection.UpdatedAt);
}

/// <summary>A certificate that a SAML provider signs with, or an authority of a directory's server.</summary>
/// <param name="Thumbprint">SHA-256, in hexadecimal.</param>
/// <param name="EndsAt">Its own end date. For <c>saml</c>, AuthServer doesn't look at it: the provider replaces it around then.</param>
internal sealed record CertificateResponse(string Thumbprint, DateTimeOffset EndsAt);

/// <param name="Administrator">The tenant's first administrator, invited by email.</param>
/// <param name="Theme">The name of one of the server's themes (ADR-0037); null for none.</param>
internal sealed record CreateTenantRequest(
    string Slug, string DisplayName, TenantAdministratorRequest Administrator, SignUpMode SignUp = SignUpMode.Closed, string? Theme = null);

/// <param name="Language">A BCP 47 tag; null for the tenant's default.</param>
internal sealed record TenantAdministratorRequest(string Email, string? FirstName = null, string? LastName = null, string? Language = null)
{
    public TenantAdministrator ToAdministrator() => new(Email, FirstName, LastName, Language);
}

/// <summary>A tenant's changes. The slug is fixed: it is the tenant's issuer.</summary>
internal sealed class TenantPatchRequest : MergePatch
{
    public string? DisplayName { get; set => field = Present(value); }

    public SignUpMode? SignUp { get; set => field = Present(value); }

    public TenantStatus? Status { get; set => field = Present(value); }

    /// <summary>The name of one of the server's themes (ADR-0037); null for none.</summary>
    public string? Theme { get; set => field = Present(value); }
}

/// <param name="Theme">Null for none. The server may no longer define it (ADR-0037).</param>
/// <param name="Issuer">The tenant's issuer, as this request reaches the server.</param>
internal sealed record TenantResponse(
    Guid Id, string Slug, string DisplayName, SignUpMode SignUp, TenantStatus Status, string? Theme, DateTimeOffset CreatedAt, string Issuer)
{
    public static TenantResponse From(Tenant tenant, HttpRequest request) => new(
        tenant.Id, tenant.Slug, tenant.DisplayName, tenant.SignUp, tenant.Status, tenant.Theme, tenant.CreatedAt, TenantPaths.Issuer(request, tenant.Slug));
}

/// <summary>The tenant's own settings (ADR-0016). A lifetime (ADR-0029) is null when it follows the server's.</summary>
internal sealed record TenantSettingsResponse(
    IReadOnlyList<string> Languages, string DefaultLanguage, string? AccentColor, string? EmailSenderName, bool HasLogo, MfaPolicy Mfa,
    int PasswordMinLength, int? SessionIdleSeconds, int? SessionMaxSeconds, int? AccessTokenSeconds, int? RefreshTokenIdleSeconds,
    int? RefreshTokenMaxSeconds)
{
    public static TenantSettingsResponse From(TenantSettings settings) => new(
        settings.Languages, settings.DefaultLanguage, settings.AccentColor, settings.EmailSenderName, settings.Logo is not null,
        settings.Mfa, settings.PasswordMinLength, Seconds(settings.Lifetimes.SessionIdle), Seconds(settings.Lifetimes.SessionMax),
        Seconds(settings.Lifetimes.AccessToken), Seconds(settings.Lifetimes.RefreshTokenIdle), Seconds(settings.Lifetimes.RefreshTokenMax));

    private static int? Seconds(TimeSpan? lifetime) => (int?)lifetime?.TotalSeconds;
}

internal sealed class TenantSettingsPatchRequest : MergePatch
{
    public IReadOnlyList<string>? Languages { get; set => field = Present(value); }

    public string? DefaultLanguage { get; set => field = Present(value); }

    public string? AccentColor { get; set => field = Present(value); }

    public string? EmailSenderName { get; set => field = Present(value); }

    /// <summary><c>optional</c> or <c>required</c> (ADR-0021).</summary>
    public MfaPolicy? Mfa { get; set => field = Present(value); }

    /// <summary>The fewest characters of a new password, from 8 to 64 (ADR-0024).</summary>
    public int? PasswordMinLength { get; set => field = Present(value); }

    // The lifetimes (ADR-0029), in seconds, by whole minutes. Null goes back to the server's setting.

    public int? SessionIdleSeconds { get; set => field = Present(value); }

    public int? SessionMaxSeconds { get; set => field = Present(value); }

    public int? AccessTokenSeconds { get; set => field = Present(value); }

    public int? RefreshTokenIdleSeconds { get; set => field = Present(value); }

    public int? RefreshTokenMaxSeconds { get; set => field = Present(value); }

    /// <summary>The tenant's lifetimes with those the patch names changed.</summary>
    public TenantLifetimes ApplyTo(TenantLifetimes own) => new()
    {
        SessionIdle = Patched(nameof(SessionIdleSeconds), SessionIdleSeconds, own.SessionIdle),
        SessionMax = Patched(nameof(SessionMaxSeconds), SessionMaxSeconds, own.SessionMax),
        AccessToken = Patched(nameof(AccessTokenSeconds), AccessTokenSeconds, own.AccessToken),
        RefreshTokenIdle = Patched(nameof(RefreshTokenIdleSeconds), RefreshTokenIdleSeconds, own.RefreshTokenIdle),
        RefreshTokenMax = Patched(nameof(RefreshTokenMaxSeconds), RefreshTokenMaxSeconds, own.RefreshTokenMax),
    };

    private TimeSpan? Patched(string member, int? seconds, TimeSpan? own) =>
        !Has(member) ? own : seconds is { } value ? TimeSpan.FromSeconds(value) : null;
}

internal sealed record EmailTemplateRequest(string Subject, string Body);

/// <param name="Custom">Whether it's the tenant's own; else it's AuthServer's.</param>
internal sealed record EmailTemplateResponse(
    string Message, string Language, string Subject, string Body, bool Custom, DateTimeOffset? UpdatedAt)
{
    public static EmailTemplateResponse From(EmailTemplateView template) => new(
        template.Message, template.Language, template.Subject, template.Body, template.Custom, template.UpdatedAt);
}

internal sealed record EmailTemplateSummaryResponse(string Message, string Language, DateTimeOffset UpdatedAt)
{
    public static EmailTemplateSummaryResponse From(EmailTemplateSummary template) => new(template.Message, template.Language, template.UpdatedAt);
}

/// <summary>An audit event (ADR-0006): ids and codes, never a name or an email address.</summary>
internal sealed record AuditEventResponse(
    Guid Id,
    DateTimeOffset OccurredAt,
    string Action,
    string Outcome,
    string? Reason,
    AuditPartyResponse Actor,
    AuditPartyResponse? Subject,
    string? ClientId,
    string? IpAddress,
    IReadOnlyDictionary<string, string> Data)
{
    public static AuditEventResponse From(AuditEvent auditEvent) => new(
        auditEvent.Id,
        auditEvent.OccurredAt,
        auditEvent.Action,
        auditEvent.Outcome,
        auditEvent.Reason,
        new AuditPartyResponse(auditEvent.ActorType, auditEvent.ActorId),
        auditEvent is { SubjectType: { } type, SubjectId: { } id } ? new AuditPartyResponse(type, id) : null,
        auditEvent.ClientId,
        auditEvent.IpAddress?.ToString(),
        AuditService.DataOf(auditEvent));
}

/// <summary>Who acted, or what was acted on: a type (<c>user</c>, <c>client</c>…) and an id.</summary>
internal sealed record AuditPartyResponse(string Type, string? Id);

/// <param name="Next">The <c>cursor</c> for the next page; null on the last one.</param>
internal sealed record AuditPageResponse(IReadOnlyList<AuditEventResponse> Items, Guid? Next);

/// <param name="Actions">What the link does: <c>verify_email</c>, <c>set_password</c>, or both (an invitation).</param>
/// <param name="ClientId">The app to offer going back to afterwards.</param>
/// <param name="RedirectUri">One of that client's redirect URIs; without it, the client's home URL.</param>
/// <param name="LifetimeSeconds">How long the link works; without it, the server's setting for these actions.</param>
internal sealed record ActionEmailRequest(
    IReadOnlyList<string> Actions, string? ClientId = null, string? RedirectUri = null, long? LifetimeSeconds = null);
