using System.Net;
using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Audit;

/// <summary>
/// A record of a security or administration action, in its tenant (ADR-0006). Append-only: the database refuses to change one, or to
/// delete one before its retention ends (<see cref="AuditRetentionService"/>). It names people and apps by id only: never an email
/// address, a name, a secret or anything a person typed.
/// </summary>
public sealed class AuditEvent : ITenantOwned
{
    /// <summary>A version 7 id: in time order, so it's also the paging key.</summary>
    public Guid Id { get; set; } = Guid.CreateVersion7();

    public Guid TenantId { get; set; }

    public DateTimeOffset OccurredAt { get; set; }

    /// <summary>What happened: one of <see cref="AuditActions"/>.</summary>
    public string Action { get; set; } = string.Empty;

    /// <summary><see cref="AuditOutcomes.Success"/> or <see cref="AuditOutcomes.Failure"/>.</summary>
    public string Outcome { get; set; } = AuditOutcomes.Success;

    /// <summary>Why it failed: one of <see cref="AuditReasons"/>. Null on success.</summary>
    public string? Reason { get; set; }

    /// <summary>One of <see cref="AuditActorTypes"/>.</summary>
    public string ActorType { get; set; } = AuditActorTypes.System;

    /// <summary>A user id or a client id; null for an anonymous or system actor.</summary>
    public string? ActorId { get; set; }

    /// <summary>One of <see cref="AuditSubjectTypes"/>; null when the action names nothing, as a sign-in for an unknown account.</summary>
    public string? SubjectType { get; set; }

    public string? SubjectId { get; set; }

    /// <summary>The app involved, when there is one: the app a user signed in to, the client a link returns to.</summary>
    public string? ClientId { get; set; }

    /// <summary>The request's client address, as the host app's forwarded-headers settings give it.</summary>
    public IPAddress? IpAddress { get; set; }

    /// <summary>A JSON object of the action's own non-personal values (scopes, a count, a cause); null when it has none.</summary>
    public string? Data { get; set; }
}

/// <summary>
/// The catalog of actions (ADR-0006): <c>subject.past_tense</c>. A code never changes meaning once released; a new action is added
/// here and to the ADR's table in the change that records it.
/// </summary>
public static class AuditActions
{
    public const string UserSignedIn = "user.signed_in";
    public const string UserSignInFailed = "user.sign_in_failed";
    public const string UserLockedOut = "user.locked_out";

    /// <summary>The 100th wrong password in a row (ADR-0024): the right one is refused too, until a link sets a new one.</summary>
    public const string UserPasswordBlocked = "user.password_blocked";
    public const string UserSignedOut = "user.signed_out";
    public const string UserSessionsEnded = "user.sessions_ended";
    public const string UserRegistered = "user.registered";

    /// <summary>An administrator or a client created the user. <c>data</c>: <c>mfa_required</c>, <c>true</c>, when it was asked of them (ADR-0028).</summary>
    public const string UserCreated = "user.created";

    /// <summary>
    /// Also recorded when an administrator or a back end disables a user whom the tenant's directory had disabled: from then on, the
    /// directory can't enable them (ADR-0032).
    /// </summary>
    public const string UserDisabled = "user.disabled";
    public const string UserEnabled = "user.enabled";
    public const string UserLinkIssued = "user.link_issued";
    public const string UserEmailVerified = "user.email_verified";
    public const string UserPasswordSet = "user.password_set";

    /// <summary>
    /// <c>data</c>: <c>fields</c>, the members that changed; <c>mfa_required</c> (<c>true</c>, <c>false</c>), what it now is when it's one
    /// of them (ADR-0028); and with a new address, <c>notice</c>. What a directory calls the user has an event of its own (ADR-0032),
    /// whose <c>fields</c> are among <c>user_name</c>, <c>external_id</c> and <c>directory</c> (it now manages them), never a value.
    /// </summary>
    public const string UserUpdated = "user.updated";
    public const string UserDeleted = "user.deleted";
    public const string UserReauthenticationFailed = "user.reauthentication_failed";
    public const string UserPasswordChanged = "user.password_changed";
    public const string UserEmailChanged = "user.email_changed";

    /// <summary>A code from a new authenticator app was confirmed (ADR-0021). <c>data</c>: <c>replaced</c> (<c>true</c>, <c>false</c>).</summary>
    public const string UserMfaEnabled = "user.mfa_enabled";

    /// <summary>The user's authenticator app and recovery codes were removed, by the user, an administrator or a client (ADR-0021).</summary>
    public const string UserMfaRemoved = "user.mfa_removed";

    /// <summary>New recovery codes replaced the user's old ones, apart from a setup (ADR-0021).</summary>
    public const string UserRecoveryCodesGenerated = "user.recovery_codes_generated";

    /// <summary>A recovery code was accepted, at sign-in or when asked again (ADR-0021). <c>data</c>: <c>remaining</c>.</summary>
    public const string UserRecoveryCodeUsed = "user.recovery_code_used";

    /// <summary>
    /// The user added a passkey (ADR-0026). <c>data</c>: <c>passkey_id</c>, and <c>notice</c>, whether the email about it went
    /// (<c>sent</c>, <c>failed</c>, <c>none</c>).
    /// </summary>
    public const string UserPasskeyAdded = "user.passkey_added";

    /// <summary>One of the user's passkeys was removed, by the user, an administrator or a client (ADR-0026). <c>data</c>: <c>passkey_id</c>.</summary>
    public const string UserPasskeyRemoved = "user.passkey_removed";

    /// <summary>
    /// The user was linked to an identity provider (ADR-0030): at a sign-in, by their address, or by themselves. <c>data</c>:
    /// <c>connection_id</c>; <c>notice</c>, whether the email about it went; <c>password_removed</c>, <c>true</c>, when nobody had
    /// confirmed the address.
    /// </summary>
    public const string UserExternalLoginAdded = "user.external_login_added";

    /// <summary>
    /// One of the user's links was removed, by them or by an administrator (ADR-0030). <c>data</c>: <c>connection_id</c>. Links that go
    /// with their connection are counted in <see cref="ConnectionDeleted"/>.
    /// </summary>
    public const string UserExternalLoginRemoved = "user.external_login_removed";
    public const string AuthorizationGranted = "authorization.granted";
    public const string AuthorizationRevoked = "authorization.revoked";
    public const string TokenRevoked = "token.revoked";
    public const string ClientCreated = "client.created";
    public const string ClientUpdated = "client.updated";
    public const string ClientDeleted = "client.deleted";
    public const string ClientSecretRotated = "client.secret_rotated";
    public const string ApiScopeCreated = "api_scope.created";
    public const string ApiScopeUpdated = "api_scope.updated";
    public const string ApiScopeDeleted = "api_scope.deleted";
    public const string TenantCreated = "tenant.created";
    public const string TenantUpdated = "tenant.updated";

    /// <summary>A tenant's administrators changed its languages or branding (ADR-0016). <c>data</c>: <c>fields</c>.</summary>
    public const string TenantSettingsChanged = "tenant.settings_changed";

    /// <summary>
    /// A tenant's administrators saved or reset one of its email templates (ADR-0016). <c>data</c>: <c>message</c>, <c>language</c>,
    /// <c>action</c> (<c>saved</c> or <c>reset</c>).
    /// </summary>
    public const string TenantEmailTemplateChanged = "tenant.email_template_changed";

    /// <summary>
    /// A connection to an identity provider was made (ADR-0030). <c>data</c>: <c>kind</c>, and its rules (<c>enabled</c>,
    /// <c>create_users</c>, <c>required</c>, <c>trusts_second_factor</c>).
    /// </summary>
    public const string ConnectionCreated = "connection.created";

    /// <summary><c>data</c>: <c>fields</c>, the members that changed, and for each rule among them what it now is. Never the secret.</summary>
    public const string ConnectionUpdated = "connection.updated";

    /// <summary><c>data</c>: <c>links</c>, how many users were linked to it.</summary>
    public const string ConnectionDeleted = "connection.deleted";

    /// <summary>
    /// A rate limit refused a request (ADR-0023); the reason names the limit. Once per limit, IP address (or email address, or service
    /// client), tenant and window, however many requests it refuses. The subject is the service client, when it's one's limit.
    /// </summary>
    public const string RequestLimited = "request.limited";

    public static IReadOnlyList<string> All { get; } =
    [
        UserSignedIn, UserSignInFailed, UserLockedOut, UserSignedOut, UserSessionsEnded, UserRegistered, UserCreated, UserDisabled,
        UserEnabled, UserLinkIssued, UserEmailVerified, UserPasswordSet, AuthorizationGranted, AuthorizationRevoked, TokenRevoked,
        ClientCreated, ClientUpdated, ApiScopeCreated, ApiScopeUpdated, TenantCreated, TenantUpdated, UserUpdated, UserDeleted,
        ClientDeleted, ClientSecretRotated, ApiScopeDeleted, UserReauthenticationFailed, UserPasswordChanged, UserEmailChanged,
        TenantSettingsChanged, TenantEmailTemplateChanged, UserMfaEnabled, UserMfaRemoved, UserRecoveryCodesGenerated,
        UserRecoveryCodeUsed, RequestLimited, UserPasswordBlocked, UserPasskeyAdded, UserPasskeyRemoved,
        UserExternalLoginAdded, UserExternalLoginRemoved, ConnectionCreated, ConnectionUpdated, ConnectionDeleted,
    ];
}

public static class AuditOutcomes
{
    public const string Success = "success";
    public const string Failure = "failure";
}

/// <summary>Why an action failed. Users never see these: every sign-in failure gets the same answer (CLAUDE.md, rule 6).</summary>
public static class AuditReasons
{
    /// <summary>No account has the email given. The event names no one, and nothing typed is kept.</summary>
    public const string UnknownAccount = "unknown_account";
    public const string WrongPassword = "wrong_password";
    public const string LockedOut = "locked_out";

    /// <summary>
    /// The account's address isn't confirmed. On <c>user.sign_in_failed</c> the password, or passkey, was right: a wrong password records
    /// <c>wrong_password</c> since 2026-12-18 (before, this reason covered both). On <c>user.reauthentication_failed</c> the account
    /// was refused before its password was checked.
    /// </summary>
    public const string EmailUnconfirmed = "email_unconfirmed";
    public const string Disabled = "disabled";

    /// <summary>A wrong code from an authenticator app or a wrong recovery code, or a code already accepted (ADR-0021).</summary>
    public const string WrongCode = "wrong_code";

    /// <summary>A code from an authenticator app, refused after 100 wrong ones in a row (ADR-0021).</summary>
    public const string CodesBlocked = "codes_blocked";

    /// <summary>A password, right or wrong, refused after 100 wrong ones in a row (ADR-0024).</summary>
    public const string PasswordBlocked = "password_blocked";

    /// <summary>
    /// A passkey refused at sign-in: unknown, removed, another tenant's or user's, not unlocked, or an answer already used (ADR-0026).
    /// Without a subject, unless a password already named the user.
    /// </summary>
    public const string PasskeyRefused = "passkey_refused";

    // A sign-in through an identity provider (ADR-0030). data names the connection.

    /// <summary>
    /// The provider's answer wasn't taken: an error, a wrong signature, issuer or audience, one already used or from another browser.
    /// <c>data</c>'s <c>error</c> says more when it can: an OAuth error code, or <c>unreachable</c>. Without a subject.
    /// </summary>
    public const string ProviderRefused = "provider_refused";

    /// <summary>
    /// Nobody is linked to the person, and their address doesn't count: outside the connection's domains, not vouched for by the provider,
    /// or that of a user linked to another of its accounts.
    /// </summary>
    public const string EmailNotTrusted = "email_not_trusted";

    /// <summary>Nobody has the person's address, and the connection doesn't create users.</summary>
    public const string NoAccount = "no_account";

    /// <summary>The address is an administrator's, who links their account themselves.</summary>
    public const string AdministratorNotLinked = "administrator_not_linked";

    /// <summary>A password or a passkey, right or wrong, or another connection's provider, of a user whose connection is the only way in.</summary>
    public const string ProviderRequired = "provider_required";

    // Which limit refused, on request.limited (ADR-0023).

    /// <summary>Too many failed sign-ins from the IP address.</summary>
    public const string FailedSignIns = "failed_sign_ins";

    /// <summary>Too many password and code checks waiting for the IP address.</summary>
    public const string ChecksAtOnce = "checks_at_once";

    /// <summary>Too many sign-in attempts for one email address, whether or not it has an account. The address isn't kept.</summary>
    public const string SignIns = "sign_ins";

    /// <summary>Too many "forgot password" and registration forms from the IP address.</summary>
    public const string EmailRequests = "email_requests";

    /// <summary>Too many requests from the service client.</summary>
    public const string ClientRequests = "client_requests";
}

public static class AuditActorTypes
{
    /// <summary>A user of the tenant: signed in, or identified by what they did (a password, a link).</summary>
    public const string User = "user";

    /// <summary>A client of the tenant: a service client calling the admin API, or any client at a protocol endpoint.</summary>
    public const string Client = "client";

    /// <summary>An administrator of the operators' tenant, acting in another tenant (creating its first administrator).</summary>
    public const string Operator = "operator";

    /// <summary>A service client of the operators' tenant, acting in another tenant (creating its first administrator, ADR-0007).</summary>
    public const string OperatorClient = "operator_client";

    /// <summary>A request that names no one, such as a sign-in for an unknown account or a wrong password.</summary>
    public const string Anonymous = "anonymous";

    /// <summary>The server itself, outside any request: start-up, the bootstrap administrator.</summary>
    public const string System = "system";
}

public static class AuditSubjectTypes
{
    public const string User = "user";
    public const string Client = "client";
    public const string ApiScope = "api_scope";
    public const string Tenant = "tenant";

    /// <summary>A tenant's connection to an identity provider (ADR-0030).</summary>
    public const string Connection = "connection";
}

/// <summary>Who did something.</summary>
public sealed record AuditActor(string Type, string? Id)
{
    public static AuditActor System { get; } = new(AuditActorTypes.System, null);

    public static AuditActor Anonymous { get; } = new(AuditActorTypes.Anonymous, null);

    public static AuditActor User(Guid userId) => new(AuditActorTypes.User, userId.ToString());

    public static AuditActor User(string userId) => new(AuditActorTypes.User, userId);

    public static AuditActor Client(string clientId) => new(AuditActorTypes.Client, clientId);

    public static AuditActor Operator(string userId) => new(AuditActorTypes.Operator, userId);

    public static AuditActor OperatorClient(string clientId) => new(AuditActorTypes.OperatorClient, clientId);
}

/// <summary>What something was done to.</summary>
public sealed record AuditSubject(string Type, string Id)
{
    public static AuditSubject User(Guid userId) => new(AuditSubjectTypes.User, userId.ToString());

    public static AuditSubject Client(string clientId) => new(AuditSubjectTypes.Client, clientId);

    public static AuditSubject ApiScope(string name) => new(AuditSubjectTypes.ApiScope, name);

    public static AuditSubject Tenant(Guid tenantId) => new(AuditSubjectTypes.Tenant, tenantId.ToString());

    public static AuditSubject Connection(Guid connectionId) => new(AuditSubjectTypes.Connection, connectionId.ToString());
}
