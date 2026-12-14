using AuthServer.Core.Audit;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.RazorPages;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Audit;

/// <summary>
/// The tenant's audit events, newest first, for its administrators (ADR-0006). Filtered by a user's id, never by an email address:
/// the filter travels in the URL.
/// </summary>
public sealed class IndexModel(AuditService audit, UserManager<User> userManager) : PageModel
{
    public const int PageSize = 50;

    [BindProperty(SupportsGet = true)]
    public Guid? UserId { get; set; }

    [BindProperty(SupportsGet = true)]
    public Guid? Before { get; set; }

    public IReadOnlyList<AuditEventRow> Events { get; private set; } = [];

    public Guid? Next { get; private set; }

    /// <summary>The filtered user's email address, or null if they aren't one of this tenant's users.</summary>
    public string? UserEmail { get; private set; }

    public async Task<IActionResult> OnGetAsync(CancellationToken cancellationToken)
    {
        if (!ModelState.IsValid)
            return BadRequest();

        var page = await audit.ListAsync(
            new AuditQuery(Before, UserId is { } userId ? AuditSubject.User(userId) : null, Limit: PageSize), cancellationToken);
        Next = page.Next;

        // Events keep ids only; the page shows the tenant's users by their email address. An operator acting from the operators'
        // tenant, or a client, stays an id.
        var userIds = page.Items
            .SelectMany(e => new[] { (e.ActorType, e.ActorId), (e.SubjectType, e.SubjectId) })
            .Where(party => party.Item1 == AuditSubjectTypes.User && Guid.TryParse(party.Item2, out _))
            .Select(party => Guid.Parse(party.Item2!))
            .Concat(UserId is { } filtered ? [filtered] : [])
            .Distinct()
            .ToList();
        var query = userManager.Users.Where(user => userIds.Contains(user.Id));
        // The EF Core store's queries are async-enumerable; this keeps the page off a blocking database call.
        var users = query is IAsyncEnumerable<User> asyncQuery ? await asyncQuery.ToListAsync(cancellationToken) : [.. query];
        var emails = users.ToDictionary(user => user.Id.ToString(), user => user.Email);

        if (UserId is { } id)
            UserEmail = emails.GetValueOrDefault(id.ToString());

        Events =
        [
            .. page.Items.Select(e => new AuditEventRow(
                e.OccurredAt,
                e.Action,
                e.Reason,
                Party(e.ActorType, e.ActorId, emails),
                e.SubjectType is { } type ? Party(type, e.SubjectId, emails) : null,
                e.ClientId,
                e.IpAddress?.ToString(),
                AuditService.DataOf(e))),
        ];
        return Page();
    }

    private static AuditPartyRow Party(string type, string? id, Dictionary<string, string?> emails) =>
        new(type, id, type == AuditSubjectTypes.User && id is not null ? emails.GetValueOrDefault(id) : null);

    public sealed record AuditEventRow(
        DateTimeOffset OccurredAt,
        string Action,
        string? Reason,
        AuditPartyRow Actor,
        AuditPartyRow? Subject,
        string? ClientId,
        string? IpAddress,
        IReadOnlyDictionary<string, string> Data);

    /// <param name="Email">A user of this tenant, by their address.</param>
    public sealed record AuditPartyRow(string Type, string? Id, string? Email)
    {
        /// <summary>A user of this tenant: the page can filter by them.</summary>
        public Guid? UserId => Email is not null && Guid.TryParse(Id, out var id) ? id : null;
    }
}
