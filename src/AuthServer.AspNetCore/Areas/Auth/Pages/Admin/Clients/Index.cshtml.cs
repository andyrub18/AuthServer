using AuthServer.Core.Clients;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Clients;

public sealed class IndexModel(ClientService clients) : PageModel
{
    public IReadOnlyList<ClientSummary> Clients { get; private set; } = [];

    public async Task OnGetAsync(CancellationToken cancellationToken) =>
        Clients = await clients.ListAsync(cancellationToken);
}
