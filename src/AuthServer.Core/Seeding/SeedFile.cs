using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;

namespace AuthServer.Core.Seeding;

/// <summary>
/// What a seed file lists (ADR-0009): tenants, and in each its API scopes, clients and users. Seeding creates those that don't exist yet
/// and leaves the others as they are.
/// </summary>
internal sealed record SeedFile(IReadOnlyList<SeedTenant> Tenants);

/// <param name="Slug">The tenant's key. <c>system</c> names the operators' tenant, whose settings aren't seeded.</param>
/// <param name="DisplayName">Required for a tenant other than <c>system</c>.</param>
/// <param name="SignUp">Closed when absent.</param>
/// <param name="Theme">The name of one of the server's themes (ADR-0037); none when absent.</param>
internal sealed record SeedTenant(
    string Slug,
    string? DisplayName = null,
    SignUpMode? SignUp = null,
    string? Theme = null,
    IReadOnlyList<SeedScope>? Scopes = null,
    IReadOnlyList<SeedClient>? Clients = null,
    IReadOnlyList<SeedUser>? Users = null);

/// <param name="Name">The scope's key in its tenant.</param>
/// <param name="Resources">The APIs its tokens are for; the scope's name when absent.</param>
internal sealed record SeedScope(string Name, string? DisplayName = null, string? Description = null, IReadOnlyList<string>? Resources = null);

/// <param name="ClientId">The client's key in its tenant.</param>
/// <param name="Secret">
/// Required for every type but public. In the file, a reference to an environment variable (<c>${NAME}</c>); once read, its value.
/// </param>
/// <param name="Scopes">API scopes, or admin scopes for a service client.</param>
internal sealed record SeedClient(
    string ClientId,
    string DisplayName,
    ClientType Type,
    string? Secret = null,
    IReadOnlyList<string>? RedirectUris = null,
    IReadOnlyList<string>? PostLogoutRedirectUris = null,
    string? HomeUri = null,
    IReadOnlyList<string>? Scopes = null)
{
    // A record prints every member: never the secret, should a client ever reach a message or a log.
    public override string ToString() => $"{nameof(SeedClient)} {{ {nameof(ClientId)} = {ClientId} }}";
}

/// <param name="Email">The user's key in its tenant.</param>
/// <param name="Id">A given id, which becomes the user's <c>sub</c>; it must be free on the whole server. A new one when absent.</param>
/// <param name="Password">
/// Absent: the user is invited, and seeding sends no email. In the file, a reference to an environment variable (<c>${NAME}</c>);
/// once read, its value. Only with <paramref name="EmailVerified"/> (ADR-0020).
/// </param>
/// <param name="EmailVerified">
/// Whether the address counts as verified: a user signs in only with a verified one. Required with a password: whoever writes a
/// password vouches for the address (ADR-0020).
/// </param>
/// <param name="Administrator">Administers the tenant in the console; in the operators' tenant, an operator.</param>
internal sealed record SeedUser(
    string Email,
    Guid? Id = null,
    string? FirstName = null,
    string? LastName = null,
    string? Language = null,
    string? Password = null,
    bool EmailVerified = false,
    bool Administrator = false)
{
    // Neither the address nor the password, should a user ever reach a message or a log.
    public override string ToString() => $"{nameof(SeedUser)} {{ {nameof(Id)} = {Id} }}";
}
