using AuthServer.Core.Tenancy;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Tenants;

public sealed class IndexModel(TenantService tenants) : PageModel
{
    public IReadOnlyList<Tenant> Tenants { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken cancellationToken) => Tenants = await tenants.ListAsync(cancellationToken);
}
