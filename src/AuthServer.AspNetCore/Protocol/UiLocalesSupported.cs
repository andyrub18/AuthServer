using System.Text.Json;
using AuthServer.Core.Tenancy;
using OpenIddict.Abstractions;
using OpenIddict.Server;
using static OpenIddict.Abstractions.OpenIddictConstants;
using static OpenIddict.Server.OpenIddictServerEvents;

namespace AuthServer.AspNetCore.Protocol;

/// <summary>
/// Publishes the tenant's languages in its discovery document as <c>ui_locales_supported</c> (ADR-0016). OpenIddict 7 reads
/// <c>ui_locales</c> on a request but has no setting for this member.
/// </summary>
internal sealed class UiLocalesSupported(ITenantContext tenantContext) : IOpenIddictServerHandler<HandleConfigurationRequestContext>
{
    public static OpenIddictServerHandlerDescriptor Descriptor { get; }
        = OpenIddictServerHandlerDescriptor.CreateBuilder<HandleConfigurationRequestContext>()
            .UseScopedHandler<UiLocalesSupported>()
            .SetOrder(int.MaxValue - 100_000)
            .SetType(OpenIddictServerHandlerType.Custom)
            .Build();

    public ValueTask HandleAsync(HandleConfigurationRequestContext context)
    {
        ArgumentNullException.ThrowIfNull(context);
        if (tenantContext.Current is { } tenant)
            context.Metadata[Metadata.UiLocalesSupported] = new OpenIddictParameter(JsonSerializer.SerializeToElement(tenant.Languages.ToArray()));
        return ValueTask.CompletedTask;
    }
}
