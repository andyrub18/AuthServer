using System.Net;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.Options;
using static OpenIddict.Abstractions.OpenIddictConstants;

namespace AuthServer.AspNetCore.Audit;

/// <summary>
/// The request's actor and address, for audit events (ADR-0006). Only AuthServer's own identities count: the admin API's service
/// client, or a session of this tenant (its <c>authserver_tenant</c> claim). A host app's own sign-in never makes anyone an actor
/// here, nor does a session of another tenant.
/// </summary>
internal sealed class HttpAuditContext(IHttpContextAccessor accessor, ITenantContext tenants, IOptions<IdentityOptions> identityOptions)
    : IAuditContext
{
    private AuditActor? _identified;

    public AuditActor Actor => _identified ?? FromRequest();

    // As the host app's forwarded-headers settings give it; IPv4 clients of a dual-stack server read as IPv4. None for an operator
    // or an operators' service client acting in another tenant: their address is the operators' business, not that tenant's (their
    // own events keep it).
    public IPAddress? IpAddress => _identified?.Type is not (AuditActorTypes.Operator or AuditActorTypes.OperatorClient)
        && accessor.HttpContext?.Connection.RemoteIpAddress is { } address
            ? address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address
            : null;

    public void Identify(AuditActor actor)
    {
        ArgumentNullException.ThrowIfNull(actor);
        _identified = actor;
    }

    private AuditActor FromRequest()
    {
        if (accessor.HttpContext is not { } context)
            return AuditActor.System;

        var tenantId = tenants.Current?.Id.ToString();
        foreach (var identity in context.User.Identities.Where(identity => identity.IsAuthenticated))
        {
            if (identity.AuthenticationType == AuthServerDefaults.AdminApiAuthenticationScheme
                && identity.FindFirst(Claims.Subject)?.Value is { Length: > 0 } clientId)
                return AuditActor.Client(clientId);

            if (tenantId is not null
                && identity.FindFirst(AuthServerClaims.TenantId)?.Value == tenantId
                && identity.FindFirst(identityOptions.Value.ClaimsIdentity.UserIdClaimType)?.Value is { Length: > 0 } userId)
                return AuditActor.User(userId);
        }

        return AuditActor.Anonymous;
    }
}
