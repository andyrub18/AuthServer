using Microsoft.Extensions.Logging;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// When a client revokes a refresh token, ends its grant too, as RFC 7009 recommends (ADR-0005): the sign-in's authorization and every
/// token issued under it. Access tokens are revoked alone. Two steps, around OpenIddict's own <c>RevokeToken</c>:
/// <list type="bullet">
/// <item>the authorization before it, so a failure there leaves nothing revoked and the client can try again. Once the authorization is
/// revoked, the server refuses all its tokens wherever it validates them (refresh, introspection, admin API);</item>
/// <item>the grant's other tokens after it: revoking them in bulk first would change the presented token's concurrency stamp, and
/// OpenIddict's own update of that token would then fail.</item>
/// </list>
/// </summary>
internal static partial class RevokeRefreshTokenGrant
{
    private static string? GrantOf(HandleRevocationRequestContext context) =>
        !context.IsRejected
        && context.GenericTokenPrincipal is { } principal
        && principal.HasTokenType(TokenTypeIdentifiers.RefreshToken)
        && principal.GetAuthorizationId() is { Length: > 0 } authorizationId
            ? authorizationId
            : null;

    internal sealed class RevokeAuthorization(IOpenIddictAuthorizationManager authorizations)
        : IOpenIddictServerHandler<HandleRevocationRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; }
            = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRevocationRequestContext>()
                .UseScopedHandler<RevokeAuthorization>()
                .SetOrder(OpenIddictServerHandlers.Revocation.AttachPrincipal.Descriptor.Order + 500)
                .SetType(OpenIddictServerHandlerType.Custom)
                .Build();

        public async ValueTask HandleAsync(HandleRevocationRequestContext context)
        {
            ArgumentNullException.ThrowIfNull(context);

            if (GrantOf(context) is not { } authorizationId)
                return;

            // A failure (a concurrent update, the database) revokes nothing: the client is told to try again, and its retry then finds
            // the token refused if the grant was revoked meanwhile. Not invalid_token, which answers 200 as if it had worked.
            if (await authorizations.FindByIdAsync(authorizationId, context.CancellationToken) is { } authorization
                && !await authorizations.TryRevokeAsync(authorization, context.CancellationToken))
            {
                context.Reject(Errors.ServerError, "The grant couldn't be revoked. Try again.");
            }
        }
    }

    internal sealed partial class RevokeTokens(IOpenIddictTokenManager tokens, ILogger<RevokeTokens> logger)
        : IOpenIddictServerHandler<HandleRevocationRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; }
            = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRevocationRequestContext>()
                .UseScopedHandler<RevokeTokens>()
                .SetOrder(OpenIddictServerHandlers.Revocation.RevokeToken.Descriptor.Order + 1_000)
                .SetType(OpenIddictServerHandlerType.Custom)
                .Build();

        public async ValueTask HandleAsync(HandleRevocationRequestContext context)
        {
            ArgumentNullException.ThrowIfNull(context);

            if (GrantOf(context) is not { } authorizationId)
                return;

            var revoked = await tokens.RevokeByAuthorizationIdAsync(authorizationId, context.CancellationToken);
            Log.GrantRevoked(logger, authorizationId, context.GenericTokenPrincipal!.GetPresenters().FirstOrDefault(), revoked);
        }

        private static partial class Log
        {
            [LoggerMessage(1, LogLevel.Information, "Revoked the grant {AuthorizationId} of client {ClientId} with its refresh token: {Count} more tokens.")]
            public static partial void GrantRevoked(ILogger logger, string authorizationId, string? clientId, long count);
        }
    }
}
