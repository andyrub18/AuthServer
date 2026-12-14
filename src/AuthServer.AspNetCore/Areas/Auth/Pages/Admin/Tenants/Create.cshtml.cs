using System.ComponentModel.DataAnnotations;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core;
using AuthServer.Core.ActionTokens;
using AuthServer.Core.Audit;
using AuthServer.Core.Email;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Microsoft.Extensions.DependencyInjection;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Tenants;

/// <summary>
/// Creates a tenant with its first administrator, invited by email: without one, nobody could manage the new tenant's users or clients.
/// </summary>
public sealed class CreateModel(
    TenantService tenants,
    UserAdminService users,
    IAuditContext audit,
    IServiceScopeFactory scopes,
    IEmailSender emailSender) : PageModel
{
    [BindProperty]
    public InputModel Input { get; set; } = new();

    public void OnGet()
    {
    }

    public async Task<IActionResult> OnPostAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return Page();

        // The new tenant's events name the operator as such: they act from the operators' tenant, not as one of the new tenant's users.
        // Checked, like the administrator, before the tenant exists: a tenant whose administrator couldn't be made would have nobody
        // to manage it.
        if (audit.Actor is not { Type: AuditActorTypes.User, Id: { } operatorId })
            throw new InvalidOperationException("Only a signed-in operator creates tenants.");
        foreach (var error in users.Check(Administrator()))
            ModelState.AddModelError(string.Empty, error);
        if (!ModelState.IsValid)
            return Page();

        var result = await tenants.CreateAsync(new TenantInput(Input.Slug, Input.DisplayName, Input.SignUp), cancellationToken);
        if (!result.Succeeded)
        {
            foreach (var error in result.Errors)
                ModelState.AddModelError(string.Empty, error);
            return Page();
        }

        var invited = await InviteAdministratorAsync(CurrentTenant.From(result.Value!), AuditActor.Operator(operatorId), cancellationToken);
        if (!invited.Succeeded)
        {
            ModelState.AddModelError(string.Empty, $"The tenant was created, but its administrator wasn't: {invited.Errors[0]}");
            return Page();
        }

        return RedirectToPage("./Index");
    }

    // The new tenant's own services, on a scope of its own: the user, their link and its URL all belong to that tenant (ADR-0001).
    private async Task<AdminResult> InviteAdministratorAsync(CurrentTenant tenant, AuditActor actor, CancellationToken cancellationToken)
    {
        await using var scope = scopes.CreateAsyncScope();
        scope.ServiceProvider.GetRequiredService<TenantContext>().Use(tenant);
        scope.ServiceProvider.GetRequiredService<AuditService>().Identify(actor);

        var tenantUsers = scope.ServiceProvider.GetRequiredService<UserAdminService>();
        var created = await tenantUsers.CreateAsync(Administrator(), cancellationToken);
        if (!created.Succeeded)
            return AdminResult.Failure(created.Errors);

        var actionTokens = scope.ServiceProvider.GetRequiredService<ActionTokenService>();
        await ActionEmail.SendAsync(created.Value!, tenant, ActionPurpose.Invitation, options: null, actionTokens, emailSender, Request, cancellationToken);
        return AdminResult.Success();
    }

    private NewUser Administrator() =>
        new(Input.AdministratorEmail, Input.AdministratorFirstName, Input.AdministratorLastName, IsAdministrator: true);

    public sealed class InputModel
    {
        public string Slug { get; set; } = string.Empty;

        public string DisplayName { get; set; } = string.Empty;

        public SignUpMode SignUp { get; set; } = SignUpMode.Closed;

        [Required]
        [EmailAddress]
        [Display(Name = "Administrator's email")]
        public string AdministratorEmail { get; set; } = string.Empty;

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "First name")]
        public string? AdministratorFirstName { get; set; }

        [StringLength(UserAdminService.MaxNameLength)]
        [Display(Name = "Last name")]
        public string? AdministratorLastName { get; set; }
    }
}
