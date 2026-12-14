using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// Narrows who may introspect or revoke a token (ADR-0005). OpenIddict lets a token's audiences and presenters do both, and lets anyone
/// do both for an access token that names no audience (an <c>openid</c>-only sign-in, a service token without a scope). Here, after
/// OpenIddict's own checks:
/// <list type="bullet">
/// <item>an API introspects only access tokens it's an audience of;</item>
/// <item>a client revokes only tokens issued to it (their presenter).</item>
/// </list>
/// Either refusal is <c>invalid_token</c>, which OpenIddict answers as <c>{"active": false}</c> and as a revocation's empty 200: the
/// caller learns nothing about the token.
/// </summary>
internal static class AuthorizedParty
{
    internal sealed class IntrospectionAudience : IOpenIddictServerHandler<ValidateIntrospectionRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; }
            = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateIntrospectionRequestContext>()
                .UseSingletonHandler<IntrospectionAudience>()
                .SetOrder(OpenIddictServerHandlers.Introspection.ValidateAuthorizedParty.Descriptor.Order + 1_000)
                .SetType(OpenIddictServerHandlerType.Custom)
                .Build();

        public ValueTask HandleAsync(ValidateIntrospectionRequestContext context)
        {
            ArgumentNullException.ThrowIfNull(context);

            if (context.GenericTokenPrincipal is not { } principal
                || !principal.HasTokenType(TokenTypeIdentifiers.AccessToken)
                || string.IsNullOrEmpty(context.ClientId)
                || !principal.HasAudience(context.ClientId))
            {
                context.Reject(Errors.InvalidToken, "The token isn't an access token issued for this API.");
            }

            return ValueTask.CompletedTask;
        }
    }

    internal sealed class RevocationPresenter : IOpenIddictServerHandler<ValidateRevocationRequestContext>
    {
        public static OpenIddictServerHandlerDescriptor Descriptor { get; }
            = OpenIddictServerHandlerDescriptor.CreateBuilder<ValidateRevocationRequestContext>()
                .UseSingletonHandler<RevocationPresenter>()
                .SetOrder(OpenIddictServerHandlers.Revocation.ValidateAuthorizedParty.Descriptor.Order + 1_000)
                .SetType(OpenIddictServerHandlerType.Custom)
                .Build();

        public ValueTask HandleAsync(ValidateRevocationRequestContext context)
        {
            ArgumentNullException.ThrowIfNull(context);

            if (context.GenericTokenPrincipal is not { } principal
                || string.IsNullOrEmpty(context.ClientId)
                || !principal.HasPresenter(context.ClientId))
            {
                context.Reject(Errors.InvalidToken, "The token wasn't issued to this client.");
            }

            return ValueTask.CompletedTask;
        }
    }
}
