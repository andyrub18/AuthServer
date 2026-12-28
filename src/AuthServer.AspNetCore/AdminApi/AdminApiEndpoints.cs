using System.Globalization;
using AuthServer.AspNetCore.Identity;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Clients;
using AuthServer.Core.Email;
using AuthServer.Core.Sessions;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.AdminApi;

/// <summary>
/// The admin API (ADR-0004, ADR-0007), at <c>/t/{slug}/api/admin/v1</c>: what a product's back end does to the tenant's users,
/// clients, API scopes and sign-in providers, and what the operators' service clients do to tenants. Each call acts in the tenant of its URL, with a
/// service client's token from that tenant. Bearer tokens only, so no antiforgery and no cookies.
/// </summary>
internal static partial class AdminApiEndpoints
{
    internal const string BasePath = "api/admin/v1";

    public static void Map(IEndpointRouteBuilder endpoints)
    {
        var api = endpoints.MapGroup(BasePath)
            .WithMetadata(TenantEndpointMetadata.Instance)
            .AddEndpointFilter(TenantRequired.EndpointFilter)
            .AddEndpointFilter(NoStore)
            .AddEndpointFilter(LimitClientAsync);

        var users = api.MapGroup("users");
        users.MapPost("", CreateUserAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapPost("lookup", LookupUsersAsync).RequireAuthorization(AuthServerDefaults.AdminUsersReadPolicy);
        users.MapPost("search", SearchUsersAsync).RequireAuthorization(AuthServerDefaults.AdminUsersReadPolicy);
        users.MapGet("{id:guid}", GetUserAsync).RequireAuthorization(AuthServerDefaults.AdminUsersReadPolicy);
        users.MapPatch("{id:guid}", UpdateUserAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapDelete("{id:guid}", DeleteUserAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapPost("{id:guid}/disable", DisableUserAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapPost("{id:guid}/enable", EnableUserAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapGet("{id:guid}/sessions", ListSessionsAsync).RequireAuthorization(AuthServerDefaults.AdminUsersReadPolicy);
        users.MapPost("{id:guid}/sessions/end", EndSessionsAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapPost("{id:guid}/action-email", SendActionEmailAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);
        users.MapPost("{id:guid}/mfa/reset", ResetMfaAsync).RequireAuthorization(AuthServerDefaults.AdminUsersManagePolicy);

        api.MapGet("audit-events", ListAuditEventsAsync).RequireAuthorization(AuthServerDefaults.AdminAuditReadPolicy);

        MapClientsAndScopes(api);
        MapConnections(api);
        MapTenants(api);
        MapTenant(api);
    }

    private static async Task<IResult> CreateUserAsync(
        HttpContext context, [FromServices] UserAdminService users, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<CreateUserRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var result = await users.CreateAsync(
            new NewUser(body.Email, body.FirstName, body.LastName, body.Language, body.Id, MfaRequired: body.MfaRequired), cancellationToken);
        if (result.Succeeded)
        {
            AdminApiLog.UserCreated(Logger(context), Caller(context), result.Value!.Id);
            context.Response.Headers.Location = $"{context.Request.PathBase}/{BasePath}/users/{result.Value.Id}";
            return AdminApiResults.Ok(UserResponse.From(result.Value, passkeyCount: 0), StatusCodes.Status201Created);
        }

        // The existing user's id, so the caller can link to them: it may read users anyway.
        if (result.Code == UserAdminService.EmailTaken.Code)
        {
            var existing = await users.FindByEmailAsync(body.Email);
            return AdminApiResults.Problem(StatusCodes.Status409Conflict, result.Code, UserAdminService.EmailTaken.Message, userId: existing?.Id);
        }

        return AdminApiResults.Problem(
            result.Code == UserAdminService.IdTaken.Code ? StatusCodes.Status409Conflict : StatusCodes.Status400BadRequest, result);
    }

    // An exact email lookup: what a product needs to link its own records to a user. A POST, so the address stays out of the URL
    // and every log that keeps URLs (CLAUDE.md, rule 7).
    private static async Task<IResult> LookupUsersAsync(
        HttpContext context, [FromServices] UserAdminService users, [FromServices] PasskeyService passkeys, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<UserLookupRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        if (string.IsNullOrWhiteSpace(body.Email))
            return AdminApiResults.Invalid("An 'email' is required.");

        var user = await users.FindByEmailAsync(body.Email);
        return AdminApiResults.Ok(new ItemsResponse<UserResponse>(
            user is null ? [] : [UserResponse.From(user, await passkeys.CountAsync(user, cancellationToken))]));
    }

    // Listing and searching, a page at a time (ADR-0007). A POST for the same reason as the lookup: its terms are often addresses.
    private static async Task<IResult> SearchUsersAsync(
        HttpContext context, [FromServices] UserAdminService users, [FromServices] PasskeyService passkeys, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<UserSearchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var result = await users.SearchAsync(
            new UserSearch(body.Query, body.Status, body.Cursor, body.Limit ?? UserAdminService.DefaultPageSize), cancellationToken);
        if (!result.Succeeded)
            return AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);

        var page = result.Value!;
        var counts = await passkeys.CountAsync([.. page.Items.Select(user => user.Id)], cancellationToken);
        return AdminApiResults.Ok(new PageResponse<UserResponse>(
            [.. page.Items.Select(user => UserResponse.From(user, counts.GetValueOrDefault(user.Id)))], page.Next));
    }

    private static async Task<IResult> GetUserAsync(
        Guid id, [FromServices] UserAdminService users, [FromServices] PasskeyService passkeys, CancellationToken cancellationToken) =>
        await users.FindAsync(id) is { } user
            ? AdminApiResults.Ok(UserResponse.From(user, await passkeys.CountAsync(user, cancellationToken)))
            : UserNotFound();

    // A merge patch (ADR-0007). A new email address is unverified: the user verifies it before signing in again.
    private static async Task<IResult> UpdateUserAsync(
        HttpContext context, Guid id, [FromServices] UserAdminService users, [FromServices] PasskeyService passkeys, CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<UserPatchRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        var errors = new List<string>();
        if (body.Has(nameof(UserPatchRequest.Email)) && body.Email is null)
            errors.Add("'email' can't be cleared.");
        if (body.Has(nameof(UserPatchRequest.MfaRequired)) && body.MfaRequired is null)
            errors.Add("'mfaRequired' can't be cleared: it's true or false.");
        if (errors.Count > 0)
            return AdminApiResults.Invalid(errors);

        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        if (user.IsAdministrator)
            return UserProtected();

        // Null clears a name or the language: Core reads an empty value as cleared, and a missing one as unchanged.
        var changes = new UserChanges(
            body.Email,
            body.Has(nameof(UserPatchRequest.FirstName)) ? body.FirstName ?? string.Empty : null,
            body.Has(nameof(UserPatchRequest.LastName)) ? body.LastName ?? string.Empty : null,
            body.Has(nameof(UserPatchRequest.Language)) ? body.Language ?? string.Empty : null,
            body.MfaRequired);

        var result = await users.UpdateAsync(user, changes, cancellationToken);
        if (result.Succeeded)
        {
            AdminApiLog.UserUpdated(Logger(context), Caller(context), user.Id);
            return AdminApiResults.Ok(UserResponse.From(result.Value!, await passkeys.CountAsync(user, cancellationToken)));
        }

        if (result.Code == UserAdminService.EmailTaken.Code)
        {
            var existing = await users.FindByEmailAsync(body.Email!);
            return AdminApiResults.Problem(StatusCodes.Status409Conflict, result.Code, UserAdminService.EmailTaken.Message, userId: existing?.Id);
        }

        return AdminApiResults.Problem(StatusCodes.Status400BadRequest, result);
    }

    // Erasure (ADR-0007): the row stays to hold the id, wiped, and the user is gone from every answer.
    private static async Task<IResult> DeleteUserAsync(
        HttpContext context, Guid id, [FromServices] UserAdminService users, CancellationToken cancellationToken)
    {
        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        if (user.IsAdministrator)
            return UserProtected();

        await users.EraseAsync(user, cancellationToken);
        AdminApiLog.UserDeleted(Logger(context), Caller(context), id);
        return Results.NoContent();
    }

    private static async Task<IResult> DisableUserAsync(
        HttpContext context, Guid id, [FromServices] UserAdminService users, CancellationToken cancellationToken)
    {
        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        if (user.IsAdministrator)
            return UserProtected();

        await users.DisableAsync(user, cancellationToken);
        AdminApiLog.UserDisabled(Logger(context), Caller(context), user.Id);
        return Results.NoContent();
    }

    private static async Task<IResult> EnableUserAsync(HttpContext context, Guid id, [FromServices] UserAdminService users)
    {
        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        // Nothing to change: the same answer for every user, so a call that changes nothing can't tell administrators apart.
        if (user.DisabledAt is null)
            return Results.NoContent();

        if (user.IsAdministrator)
            return UserProtected();

        var result = await users.EnableAsync(user);
        if (!result.Succeeded)
            return AdminApiResults.Problem(StatusCodes.Status409Conflict, result);

        AdminApiLog.UserEnabled(Logger(context), Caller(context), user.Id);
        return Results.NoContent();
    }

    private static async Task<IResult> ListSessionsAsync(
        Guid id, [FromServices] UserAdminService users, [FromServices] SessionService sessions, CancellationToken cancellationToken)
    {
        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        var active = await sessions.ListActiveAsync(user.Id, cancellationToken);
        return AdminApiResults.Ok(new ItemsResponse<SessionResponse>([.. active.Select(session => SessionResponse.From(session, sessions.EndOf(session)))]));
    }

    private static async Task<IResult> EndSessionsAsync(
        HttpContext context, Guid id, [FromServices] UserAdminService users, [FromServices] SessionService sessions, CancellationToken cancellationToken)
    {
        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        if (user.IsAdministrator)
            return UserProtected();

        var ended = await sessions.EndAllAsync(user, SessionEndCauses.Administrator, cancellationToken);
        AdminApiLog.SessionsEnded(Logger(context), Caller(context), ended, user.Id);
        return Results.NoContent();
    }

    // Removes the user's authenticator app and recovery codes (ADR-0021), and their passkeys (ADR-0026), which ends their sessions and
    // refresh tokens. The same answer when they had none.
    private static async Task<IResult> ResetMfaAsync(
        HttpContext context, Guid id, [FromServices] UserAdminService users, [FromServices] AuthenticatorService authenticators)
    {
        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        if (user.IsAdministrator)
            return UserProtected();

        if (await authenticators.ResetAsync(user))
            AdminApiLog.MfaReset(Logger(context), Caller(context), user.Id);
        return Results.NoContent();
    }

    private static async Task<IResult> SendActionEmailAsync(
        HttpContext context,
        Guid id,
        [FromServices] UserAdminService users,
        [FromServices] ClientService clients,
        [FromServices] ActionTokenService actionTokens,
        [FromServices] EmailComposer emailComposer,
        [FromServices] IEmailSender emailSender,
        [FromServices] ITenantContext tenantContext,
        CancellationToken cancellationToken)
    {
        var (body, problem) = await AdminApiResults.ReadAsync<ActionEmailRequest>(context.Request, cancellationToken);
        if (body is null)
            return problem!;

        if (ActionTokenService.PurposeFor(body.Actions) is not { } purpose)
            return AdminApiResults.Invalid(
                $"The actions must be [\"{UserActions.VerifyEmail}\"], [\"{UserActions.SetPassword}\"] or both.");

        TimeSpan? lifetime = null;
        if (body.LifetimeSeconds is { } seconds)
        {
            if (seconds <= 0 || seconds > ActionTokenService.MaxLifetime.TotalSeconds)
                return AdminApiResults.Invalid($"'lifetimeSeconds' must be between 1 and {ActionTokenService.MaxLifetime.TotalSeconds}.");
            lifetime = TimeSpan.FromSeconds(seconds);
        }

        if (body.RedirectUri is not null && body.ClientId is null)
            return AdminApiResults.Invalid("A 'redirectUri' needs its 'clientId'.");

        // Where the page offers to go afterwards: one of the client's own redirect URIs, or its home URL. Nothing else.
        if (body.ClientId is not null && await clients.FindReturnAsync(body.ClientId, body.RedirectUri, cancellationToken) is null)
            return AdminApiResults.Invalid(
                "The client is unknown or a service client, or the redirect URI isn't one of its redirect URIs, or it has no home URL.");

        if (await users.FindAsync(id) is not { } user)
            return UserNotFound();

        if (user.IsAdministrator)
            return UserProtected();

        if (user.DisabledAt is not null)
            return AdminApiResults.Problem(StatusCodes.Status409Conflict, "user.disabled", "The user is disabled: enable them first.");

        var sent = await ActionEmail.SendAsync(
            user,
            tenantContext.Current!,
            purpose,
            new ActionLinkOptions(body.ClientId, body.RedirectUri, lifetime),
            actionTokens,
            emailComposer,
            emailSender,
            context.Request,
            cancellationToken);
        if (!sent.Succeeded)
        {
            // Logged by the user's id (ADR-0013); this adds who asked. Calling again issues a new link and tries again.
            AdminApiLog.ActionEmailNotSent(Logger(context), Caller(context), purpose, user.Id);
            return AdminApiResults.Problem(StatusCodes.Status503ServiceUnavailable, ActionEmail.NotSent);
        }

        AdminApiLog.ActionEmailSent(Logger(context), Caller(context), purpose, user.Id);
        return Results.NoContent();
    }

    // The tenant's audit events, newest first (ADR-0006). The query is read here, not bound, so a malformed value gets a problem with
    // its code like every other mistake.
    private static async Task<IResult> ListAuditEventsAsync(HttpContext context, [FromServices] AuditService audit, CancellationToken cancellationToken)
    {
        var query = context.Request.Query;
        var errors = new List<string>();

        var cursor = ReadCursor(query, errors);

        Guid? userId = null;
        if (query["userId"].ToString() is { Length: > 0 } userText)
        {
            if (Guid.TryParse(userText, out var value))
                userId = value;
            else
                errors.Add("'userId' must be a user's id.");
        }

        var action = query["action"].ToString() is { Length: > 0 } actionText ? actionText : null;
        if (action is not null && !AuditActions.All.Contains(action))
            errors.Add("'action' must be one of the audit actions.");

        DateTimeOffset? since = null;
        if (query["since"].ToString() is { Length: > 0 } sinceText)
        {
            if (DateTimeOffset.TryParse(sinceText, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var value))
                since = value;
            else
                errors.Add("'since' must be a date and time, as ISO 8601.");
        }

        var limit = ReadLimit(query, AuditService.DefaultPageSize, AuditService.MaxPageSize, errors);

        if (errors.Count > 0)
            return AdminApiResults.Invalid(errors);

        var page = await audit.ListAsync(
            new AuditQuery(cursor, userId is { } id ? AuditSubject.User(id) : null, action, since, limit), cancellationToken);
        return AdminApiResults.Ok(new AuditPageResponse([.. page.Items.Select(AuditEventResponse.From)], page.Next));
    }

    // A page's position: the 'next' of the previous page.
    private static Guid? ReadCursor(IQueryCollection query, List<string> errors)
    {
        if (query["cursor"].ToString() is not { Length: > 0 } text)
            return null;

        if (Guid.TryParse(text, out var cursor))
            return cursor;

        errors.Add("'cursor' must be the 'next' of a previous page.");
        return null;
    }

    private static int ReadLimit(IQueryCollection query, int defaultLimit, int maxLimit, List<string> errors)
    {
        if (query["limit"].ToString() is not { Length: > 0 } text)
            return defaultLimit;

        if (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var limit) && limit is >= 1 && limit <= maxLimit)
            return limit;

        errors.Add($"'limit' must be between 1 and {maxLimit}.");
        return defaultLimit;
    }

    // Answers carry personal data and, once, client secrets: no cache along the way keeps them. On the API's own group only.
    private static ValueTask<object?> NoStore(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        context.HttpContext.Response.Headers.CacheControl = "no-store";
        return next(context);
    }

    // ADR-0023: one budget per service client, with its token requests. After authorization, so the caller is always known.
    private static async ValueTask<object?> LimitClientAsync(EndpointFilterInvocationContext context, EndpointFilterDelegate next)
    {
        var http = context.HttpContext;
        return await http.RequestServices.GetRequiredService<RequestLimits>().MayServeClientAsync(Caller(http)!)
            ? await next(context)
            : AdminApiResults.Problem(StatusCodes.Status429TooManyRequests, "rate_limited",
                "This client sent too many requests. Retry-After says when to try again.");
    }

    private static IResult UserNotFound() => AdminApiResults.NotFound("user.not_found", "No user has this id in this tenant.");

    // AuthServer's own administrators are the console's business: a product's back end can read them, not change them (ADR-0004).
    private static IResult UserProtected() =>
        AdminApiResults.Problem(StatusCodes.Status409Conflict, UserAdminService.Protected.Code, UserAdminService.Protected.Message);

    private static ILogger Logger(HttpContext context) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AuthServer.AdminApi");

    // The service client calling: the token's subject.
    private static string? Caller(HttpContext context) => context.User.FindFirst(Claims.Subject)?.Value;
}

/// <summary>Who did what to whom, by ids only: never an email address or a token.</summary>
internal static partial class AdminApiLog
{
    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} created user {UserId}.")]
    public static partial void UserCreated(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} disabled user {UserId}.")]
    public static partial void UserDisabled(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} enabled user {UserId}.")]
    public static partial void UserEnabled(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} ended {Count} sessions of user {UserId}.")]
    public static partial void SessionsEnded(ILogger logger, string? clientId, int count, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} removed the authenticator app and passkeys of user {UserId}.")]
    public static partial void MfaReset(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} sent a {Purpose} link to user {UserId}.")]
    public static partial void ActionEmailSent(ILogger logger, string? clientId, ActionPurpose purpose, Guid userId);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Client {ClientId} asked for a {Purpose} link to user {UserId}, which couldn't be sent.")]
    public static partial void ActionEmailNotSent(ILogger logger, string? clientId, ActionPurpose purpose, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} updated user {UserId}.")]
    public static partial void UserUpdated(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} erased user {UserId}.")]
    public static partial void UserDeleted(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} created client {TargetClientId}.")]
    public static partial void ClientCreated(ILogger logger, string? clientId, string targetClientId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} updated client {TargetClientId}.")]
    public static partial void ClientUpdated(ILogger logger, string? clientId, string targetClientId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} deleted client {TargetClientId}.")]
    public static partial void ClientDeleted(ILogger logger, string? clientId, string targetClientId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} replaced the secret of client {TargetClientId}.")]
    public static partial void ClientSecretRotated(ILogger logger, string? clientId, string targetClientId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} created API scope {ScopeName}.")]
    public static partial void ApiScopeCreated(ILogger logger, string? clientId, string scopeName);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} updated API scope {ScopeName}.")]
    public static partial void ApiScopeUpdated(ILogger logger, string? clientId, string scopeName);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} deleted API scope {ScopeName}.")]
    public static partial void ApiScopeDeleted(ILogger logger, string? clientId, string scopeName);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} created connection {ConnectionId}.")]
    public static partial void ConnectionCreated(ILogger logger, string? clientId, Guid connectionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} updated connection {ConnectionId}.")]
    public static partial void ConnectionUpdated(ILogger logger, string? clientId, Guid connectionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} deleted connection {ConnectionId}.")]
    public static partial void ConnectionDeleted(ILogger logger, string? clientId, Guid connectionId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} created tenant {TenantId}.")]
    public static partial void TenantCreated(ILogger logger, string? clientId, Guid tenantId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} updated tenant {TenantId}.")]
    public static partial void TenantUpdated(ILogger logger, string? clientId, Guid tenantId);
}
