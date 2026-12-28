using System.Text.Json.Nodes;
using AuthServer.AspNetCore.RateLimiting;
using AuthServer.AspNetCore.Tenancy;
using AuthServer.Core.Directories;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Scim;

/// <summary>
/// SCIM 2.0 for users (ADR-0032), at <c>/t/{slug}/scim/v2</c>: a tenant's directory, such as Entra ID, creates, changes and disables the
/// tenant's users. It calls with a service client's token, as the admin API's callers do, and a scope that opens this alone. Bearer
/// tokens only, so no antiforgery and no cookies.
/// </summary>
internal static partial class ScimEndpoints
{
    internal const string BasePath = "scim/v2";

    public static void Map(IEndpointRouteBuilder endpoints)
    {
        var scim = endpoints.MapGroup(BasePath)
            .WithMetadata(TenantEndpointMetadata.Instance, ScimEndpointMetadata.Instance)
            .AddEndpointFilter(TenantRequired.EndpointFilter)
            .AddEndpointFilter(NoStore)
            .AddEndpointFilter(LimitClientAsync)
            .RequireAuthorization(AuthServerDefaults.ScimManagePolicy);

        scim.MapGet("Users", ListUsersAsync);
        scim.MapPost("Users", CreateUserAsync);
        scim.MapGet("Users/{id}", GetUserAsync);
        scim.MapPut("Users/{id}", ReplaceUserAsync);
        scim.MapPatch("Users/{id}", PatchUserAsync);
        scim.MapDelete("Users/{id}", DeleteUserAsync);

        scim.MapGet("ServiceProviderConfig", (HttpContext context) => ScimResults.Ok(ScimDiscovery.ServiceProviderConfig(Root(context))));
        scim.MapGet("ResourceTypes", (HttpContext context) => ScimResults.Ok(ScimResults.List([ScimDiscovery.UserResourceType(Root(context))], 1, 1)));
        scim.MapGet("ResourceTypes/User", (HttpContext context) => ScimResults.Ok(ScimDiscovery.UserResourceType(Root(context))));
        scim.MapGet("Schemas", (HttpContext context) => ScimResults.Ok(ScimResults.List([ScimDiscovery.UserSchema(Root(context))], 1, 1)));
        scim.MapGet($"Schemas/{ScimSchemas.User}", (HttpContext context) => ScimResults.Ok(ScimDiscovery.UserSchema(Root(context))));

        // Groups, bulk requests and the rest, in SCIM's words.
        scim.Map("{**path}", () => ScimResults.Error(StatusCodes.Status404NotFound, "This server has no such SCIM resource."));
    }

    /// <summary>The absolute address that a directory is given (ADR-0032), under the tenant's public root.</summary>
    internal static string RootUnder(string publicRoot) => $"{publicRoot}/{BasePath}";

    private static async Task<IResult> ListUsersAsync(
        HttpContext context, [FromServices] DirectoryService directory, CancellationToken cancellationToken)
    {
        if (await ClientAsync(context, directory, cancellationToken) is not { } client)
            return UnknownClient();

        var (query, error) = ScimQuery.Read(context.Request.Query);
        if (query is null)
            return ScimResults.Error(error!);

        var page = query.Search is null ? new DirectoryPage([], 0) : await directory.SearchAsync(client, query.Search, cancellationToken);
        return ScimResults.Ok(ScimResults.List(page.Items.Select(Writer(context, client)), page.Total, query.StartIndex));
    }

    private static async Task<IResult> GetUserAsync(
        HttpContext context, string id, [FromServices] DirectoryService directory, CancellationToken cancellationToken)
    {
        if (await ClientAsync(context, directory, cancellationToken) is not { } client)
            return UnknownClient();
        return await FindAsync(id, directory, cancellationToken) is { } user ? ScimResults.Ok(Show(context, client, user)) : UserNotFound();
    }

    private static async Task<IResult> CreateUserAsync(
        HttpContext context, [FromServices] DirectoryService directory, CancellationToken cancellationToken)
    {
        if (await ClientAsync(context, directory, cancellationToken) is not { } client)
            return UnknownClient();

        var (body, unread) = await ScimJson.ReadAsync(context.Request, cancellationToken);
        if (unread is not null)
            return ScimResults.Error(unread);
        var (user, error) = ScimUserReader.ReadNew(body, directory.IsEmailAddress);
        if (user is null)
            return ScimResults.Error(error!);

        var result = await directory.CreateAsync(client, user, cancellationToken);
        if (!result.Succeeded)
            return ScimResults.Error(ScimError.From(result.Code, result.Errors));

        var created = result.Value!;
        ScimLog.UserCreated(Logger(context), Caller(context), created.User.Id);
        context.Response.Headers.Location = ScimUserWriter.Location(created.User.Id, UsersUrl(context));
        return ScimResults.Ok(Show(context, client, created), StatusCodes.Status201Created);
    }

    private static Task<IResult> ReplaceUserAsync(
        HttpContext context, string id, [FromServices] DirectoryService directory, CancellationToken cancellationToken) =>
        ChangeAsync(context, id, directory, isPatch: false, cancellationToken);

    private static Task<IResult> PatchUserAsync(
        HttpContext context, string id, [FromServices] DirectoryService directory, CancellationToken cancellationToken) =>
        ChangeAsync(context, id, directory, isPatch: true, cancellationToken);

    // The user as they now are is the answer, active or not: a directory reads there that someone an administrator disabled stays so.
    private static async Task<IResult> ChangeAsync(
        HttpContext context, string id, DirectoryService directory, bool isPatch, CancellationToken cancellationToken)
    {
        if (await ClientAsync(context, directory, cancellationToken) is not { } client)
            return UnknownClient();

        var (body, unread) = await ScimJson.ReadAsync(context.Request, cancellationToken);
        if (unread is not null)
            return ScimResults.Error(unread);
        if (await FindAsync(id, directory, cancellationToken) is not { } user)
            return UserNotFound();

        var (changes, error) = isPatch
            ? ScimUserReader.ReadPatch(body, user, directory.IsEmailAddress)
            : ScimUserReader.ReadWhole(body, user, directory.IsEmailAddress);
        if (changes is null)
            return ScimResults.Error(error!);

        var result = await directory.ChangeAsync(client, user, changes, cancellationToken);
        if (!result.Succeeded)
        {
            ScimLog.UserRefused(Logger(context), Caller(context), user.User.Id, result.Code);
            return ScimResults.Error(ScimError.From(result.Code, result.Errors));
        }

        ScimLog.UserChanged(Logger(context), Caller(context), user.User.Id);
        return ScimResults.Ok(Show(context, client, result.Value!));
    }

    private static async Task<IResult> DeleteUserAsync(
        HttpContext context, string id, [FromServices] DirectoryService directory, CancellationToken cancellationToken)
    {
        if (await ClientAsync(context, directory, cancellationToken) is not { } client)
            return UnknownClient();
        if (await FindAsync(id, directory, cancellationToken) is not { } user)
            return UserNotFound();

        var result = await directory.EraseAsync(client, user, cancellationToken);
        if (!result.Succeeded)
        {
            ScimLog.UserRefused(Logger(context), Caller(context), user.User.Id, result.Code);
            return ScimResults.Error(ScimError.From(result.Code, result.Errors));
        }

        ScimLog.UserErased(Logger(context), Caller(context), user.User.Id);
        return Results.NoContent();
    }

    // An id is a text for SCIM: one that isn't ours is nobody's.
    private static async Task<DirectoryUser?> FindAsync(string id, DirectoryService directory, CancellationToken cancellationToken) =>
        Guid.TryParse(id, out var userId) ? await directory.FindAsync(userId, cancellationToken) : null;

    private static JsonObject Show(HttpContext context, Guid client, DirectoryUser user) => Writer(context, client)(user);

    // What the request asks for is read once, however many users it gets.
    private static Func<DirectoryUser, JsonObject> Writer(HttpContext context, Guid client)
    {
        var (usersUrl, query) = (UsersUrl(context), context.Request.Query);
        var projection = ScimProjection.From(query["attributes"], query["excludedAttributes"]);
        return user =>
        {
            var resource = ScimUserWriter.Write(user, client, usersUrl);
            return projection?.Apply(resource) ?? resource;
        };
    }

    private static string UsersUrl(HttpContext context) => $"{Root(context)}/Users";

    private static string Root(HttpContext context)
    {
        var services = context.RequestServices;
        return RootUnder(TenantPaths.PublicRoot(
            context.Request,
            services.GetRequiredService<ITenantContext>().Current!.Slug,
            services.GetRequiredService<IOptions<AuthServerOptions>>().Value.PublicOrigin));
    }

    // Every answer holds personal data, or is about someone.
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
            : ScimResults.Error(StatusCodes.Status429TooManyRequests, "This client sent too many requests. Retry-After says when to try again.");
    }

    private static Task<Guid?> ClientAsync(HttpContext context, DirectoryService directory, CancellationToken cancellationToken) =>
        directory.FindClientAsync(Caller(context)!, cancellationToken);

    // Deleted since its token was checked.
    private static IResult UnknownClient() => ScimResults.Error(StatusCodes.Status401Unauthorized, "The client no longer exists.");

    private static IResult UserNotFound() =>
        ScimResults.Error(ScimError.From(DirectoryService.NotFound.Code, [DirectoryService.NotFound.Message]));

    private static ILogger Logger(HttpContext context) =>
        context.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AuthServer.Scim");

    // The service client calling: the token's subject.
    private static string? Caller(HttpContext context) => context.User.FindFirst(Claims.Subject)?.Value;
}

/// <summary>Who did what to whom, by ids only: never a name, an address or the request's query.</summary>
internal static partial class ScimLog
{
    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} created user {UserId} through SCIM.")]
    public static partial void UserCreated(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} sent user {UserId} through SCIM.")]
    public static partial void UserChanged(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} erased user {UserId} through SCIM.")]
    public static partial void UserErased(ILogger logger, string? clientId, Guid userId);

    [LoggerMessage(Level = LogLevel.Information, Message = "Client {ClientId} was refused a change to user {UserId} through SCIM ({Code}).")]
    public static partial void UserRefused(ILogger logger, string? clientId, Guid userId, string? code);
}
