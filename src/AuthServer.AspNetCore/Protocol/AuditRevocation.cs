using AuthServer.Core.Audit;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// Records a client's revocation (ADR-0006), once OpenIddict and <see cref="RevokeRefreshTokenGrant"/> have done it and before the
/// answer goes out. A refresh token ends its sign-in's grant (<c>authorization.revoked</c>); an access token is revoked alone
/// (<c>token.revoked</c>). A token the server refused (unknown, expired, already revoked, someone else's) records nothing.
/// </summary>
internal sealed class AuditRevocation(AuditService audit) : IOpenIddictServerHandler<HandleRevocationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleRevocationRequestContext>()
            .UseScopedHandler<AuditRevocation>()
            .SetOrder(RevokeRefreshTokenGrant.RevokeTokens.Descriptor.Order + 1_000)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public async ValueTask HandleAsync(HandleRevocationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        // The request's client was validated as the token's presenter (AuthorizedParty.RevocationPresenter).
        if (context.IsRejected || context.GenericTokenPrincipal is not { } principal || context.Request.ClientId is not { Length: > 0 } clientId)
            return;

        var action = principal.HasTokenType(TokenTypeIdentifiers.RefreshToken)
            ? AuditActions.AuthorizationRevoked
            : AuditActions.TokenRevoked;

        // A user's token has their id as its subject; a client's own (client credentials) has the client's id, never a GUID (ADR-0004).
        var subject = principal.GetClaim(Claims.Subject) switch
        {
            { } sub when Guid.TryParse(sub, out var userId) => AuditSubject.User(userId),
            { Length: > 0 } sub => AuditSubject.Client(sub),
            _ => null,
        };

        audit.Identify(AuditActor.Client(clientId));
        await audit.RecordAsync(new AuditRecord(action, subject, ClientId: clientId));
    }
}
