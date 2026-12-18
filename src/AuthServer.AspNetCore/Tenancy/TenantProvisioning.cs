using AuthServer.AspNetCore.Identity;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Tenancy;

/// <summary>A new tenant's first administrator. They administer the tenant, and set their password through an emailed invitation.</summary>
/// <param name="Language">A BCP 47 tag; null for the tenant's default.</param>
internal sealed record TenantAdministrator(string Email, string? FirstName, string? LastName, string? Language = null)
{
    public NewUser AsNewUser() => new(Email, FirstName, LastName, Language, IsAdministrator: true);
}

/// <summary>
/// Creates a tenant with its first administrator, invited by email: without one, nobody could manage the new tenant's users or clients.
/// The console's page and the admin API do it the same way (ADR-0007). Runs in the operators' tenant, where <c>tenant.created</c> goes.
/// </summary>
internal sealed class TenantProvisioning(TenantService tenants, UserAdminService users, IAuditContext audit, IServiceScopeFactory scopes)
{
    /// <summary>
    /// Checks the administrator, then creates the tenant, then the administrator in it, and emails them an invitation. A tenant's
    /// failure (<see cref="TenantService.SlugTaken"/>, a malformed slug) or the administrator's comes back before anything is stored.
    /// </summary>
    public async Task<AdminResult<Tenant>> CreateAsync(
        TenantInput input, TenantAdministrator administrator, HttpRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(administrator);

        // The new tenant's events name who acts from the operators' tenant as such, not as one of the new tenant's users: an operator
        // or one of the operators' service clients (ADR-0006, ADR-0007).
        var actor = audit.Actor switch
        {
            { Type: AuditActorTypes.User, Id: { } userId } => AuditActor.Operator(userId),
            { Type: AuditActorTypes.Client, Id: { } clientId } => AuditActor.OperatorClient(clientId),
            _ => throw new InvalidOperationException("Only an operator or an operators' service client creates tenants."),
        };

        // Before the tenant exists: a tenant whose administrator couldn't be made would have nobody to manage it.
        var newUser = administrator.AsNewUser();
        var errors = users.Check(newUser);
        if (errors.Count > 0)
            return AdminResult<Tenant>.Failure(UserAdminService.Invalid, errors);

        var result = await tenants.CreateAsync(input, cancellationToken);
        if (!result.Succeeded)
            return result;

        await InviteAdministratorAsync(CurrentTenant.From(result.Value!), newUser, actor, request, cancellationToken);
        return result;
    }

    // The new tenant's own services, on a scope of its own: the user, their link and its URL all belong to that tenant (ADR-0001).
    private async Task InviteAdministratorAsync(
        CurrentTenant tenant, NewUser administrator, AuditActor actor, HttpRequest request, CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(tenant);
        scope.ServiceProvider.GetRequiredService<AuditService>().Identify(actor);

        var created = await scope.ServiceProvider.GetRequiredService<UserAdminService>().CreateAsync(administrator, cancellationToken);

        // Checked above, in a tenant that didn't exist a moment ago: only a fault gets here. Codes only, never the address.
        if (!created.Succeeded)
            throw new InvalidOperationException(
                $"Tenant {tenant.Id} was created, but its first administrator wasn't ({created.Code ?? "unknown"}).");

        // The link and its email in the new tenant's scope: its templates, name and look, never the operators' (ADR-0016), and its
        // sender, which an embedding app's may choose by the tenant.
        var actionTokens = scope.ServiceProvider.GetRequiredService<ActionTokenService>();
        var emailComposer = scope.ServiceProvider.GetRequiredService<EmailComposer>();
        var emailSender = scope.ServiceProvider.GetRequiredService<IEmailSender>();
        var sent = await ActionEmail.SendAsync(
            created.Value!, tenant, ActionPurpose.Invitation, options: null, actionTokens, emailComposer, emailSender, request, cancellationToken);

        // Logged by the user's id (ADR-0013). Tenant creation has no answer for it yet, so it stays an error, as ADR-0015 keeps it
        // until that answer is decided: it changes the admin API's contract.
        if (!sent.Succeeded)
            throw new InvalidOperationException(
                $"Tenant {tenant.Id} was created, but its first administrator's invitation wasn't sent ({sent.Code}).");
    }
}
