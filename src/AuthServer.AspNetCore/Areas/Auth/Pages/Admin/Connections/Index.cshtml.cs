using AuthServer.Core.Connections;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>The tenant's connections to its own identity providers (ADR-0030).</summary>
public sealed class IndexModel(ConnectionService connections, TimeProvider timeProvider) : PageModel
{
    /// <summary>The <c>done</c> code after a deletion.</summary>
    internal const string DeletedCode = "deleted";

    public IReadOnlyList<ConnectionDetails> Connections { get; private set; } = [];

    public bool Deleted { get; private set; }

    public DateTimeOffset Now { get; } = timeProvider.GetUtcNow();

    public async Task OnGetAsync(string? done, CancellationToken cancellationToken)
    {
        Connections = await connections.ListAsync(cancellationToken);
        Deleted = done == DeletedCode;
    }
}
