using AuthServer.Core.ApiScopes;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Scopes;

public sealed class IndexModel(ScopeService scopes) : PageModel
{
    public IReadOnlyList<ScopeSummary> Scopes { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken cancellationToken) =>
        Scopes = await scopes.ListAsync(cancellationToken);
}
