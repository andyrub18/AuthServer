using AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Users;
using AuthServer.AspNetCore.Identity;
using AuthServer.Core.Audit;
using AuthServer.Core.Connections;
using AuthServer.Core.Users;
using Microsoft.AspNetCore.Mvc;

namespace AuthServer.AspNetCore.Areas.Auth.Pages.Admin.Connections;

/// <summary>Deletes a connection with its links, after a confirmation (ADR-0030). Its users stay.</summary>
public sealed class DeleteModel(
    ConnectionService connections, AuthServerSignInManager signInManager, AuthenticatorService authenticators, AuditService audit)
    : ConnectionPageModel(signInManager, authenticators, audit)
{
    public ConnectionDetails Connection { get; private set; } = null!;

    public async Task<IActionResult> OnGetAsync(Guid id, CancellationToken cancellationToken) =>
        await LoadAsync(id, cancellationToken) ? Page() : NotFound();

    public async Task<IActionResult> OnPostAsync(Guid id, CancellationToken cancellationToken)
    {
        if (!await LoadAsync(id, cancellationToken))
            return NotFound();
        if (await PasswordRefusalAsync(AdministratorPassword.ConnectionDelete) is { } refusal)
            return refusal;

        // Gone already is what was asked for.
        await connections.DeleteAsync(id, cancellationToken);
        return RedirectToPage("./Index", new { done = IndexModel.DeletedCode });
    }

    private async Task<bool> LoadAsync(Guid id, CancellationToken cancellationToken)
    {
        if (await connections.FindAsync(id, cancellationToken) is not { } connection)
            return false;

        Connection = connection;
        await LoadAsksCodeAsync();
        return true;
    }
}
