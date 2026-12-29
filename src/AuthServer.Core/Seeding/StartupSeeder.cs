using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Theming;
using AuthServer.Core.Users;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace AuthServer.Core.Seeding;

/// <summary>
/// Applies a seed file at startup (ADR-0009, ADR-0010). It checks the whole file against the database first, then, tenant by tenant,
/// creates the tenant, its API scopes, its clients and its users when they don't exist yet. What exists is left as it is, whatever the
/// file says, and nothing is deleted; a user erased since they were seeded with an id stays erased. Each item is created through the
/// same service as in the console, which records its audit event; outside a request, the actor is the system.
/// </summary>
/// <remarks>
/// <para>
/// There's no transaction around the file: when an item fails for a reason only the database can tell (a user id taken in another
/// tenant), the items created before it stay, and a start after the fix creates the rest.
/// </para>
/// <para>
/// What exists is checked against nothing: a client or a user that the console or the admin API changed since it was seeded never
/// stops a start. Instances started at once from the same file may race to create an item: the one whose write loses stops with the
/// database's error, and its next start finds the item.
/// </para>
/// </remarks>
public sealed class StartupSeeder(IServiceScopeFactory scopes, ILogger<StartupSeeder> logger)
{
    /// <summary>Reads a seed file's text with <see cref="SeedFileReader"/>, then applies it.</summary>
    /// <param name="json">The file's text.</param>
    /// <param name="environment">Where <c>${NAME}</c> references are looked up: the process's environment variables.</param>
    /// <param name="allowLiteralSecrets">Whether a secret or a password may be written in the file: in Development and Testing only.</param>
    /// <param name="system">The operators' tenant, where tenants are created and their <c>tenant.created</c> events go.</param>
    /// <exception cref="SeedFileException">The file breaks a rule, or an item couldn't be created.</exception>
    public Task SeedAsync(
        string json, Func<string, string?> environment, bool allowLiteralSecrets, Tenant system, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(environment);
        ArgumentNullException.ThrowIfNull(system);

        return ApplyAsync(SeedFileReader.Read(json, environment, allowLiteralSecrets), system, cancellationToken);
    }

    // Only through the reader, which checks every rule that needs no database: a file built in code would skip them.
    internal async Task ApplyAsync(SeedFile file, Tenant system, CancellationToken cancellationToken)
    {

        var stored = await CheckAsync(file, system, cancellationToken);
        var counts = new Counts();

        foreach (var tenant in file.Tenants)
        {
            var current = stored[tenant.Slug] ?? await CreateTenantAsync(tenant, system, counts, cancellationToken);
            if (stored[tenant.Slug] is not null)
                TenantKept(counts, tenant.Slug);

            foreach (var scope in tenant.Scopes ?? [])
                await CreateScopeAsync(current, scope, counts, cancellationToken);
            foreach (var client in tenant.Clients ?? [])
                await CreateClientAsync(current, client, counts, cancellationToken);
            foreach (var (user, index) in (tenant.Users ?? []).Select((user, index) => (user, index)))
                await CreateUserAsync(current, user, index, counts, cancellationToken);
        }

        logger.LogInformation("Seeding: {Created} items created, {Kept} left as they were.", counts.Created, counts.Kept);
    }

    // What only the database or the server's settings can tell, for the whole file, before anything is written: the scopes clients
    // name, an API client's API, a new tenant's theme, Identity's rules for user names, and the password rules (ADR-0024) for the users still to be created.
    private async Task<Dictionary<string, Tenant?>> CheckAsync(SeedFile file, Tenant system, CancellationToken cancellationToken)
    {
        var problems = new List<string>();
        var stored = new Dictionary<string, Tenant?>(StringComparer.Ordinal);

        foreach (var tenant in file.Tenants)
        {
            var where = $"tenant '{tenant.Slug}'";
            var found = tenant.Slug == Tenant.SystemSlug
                ? system
                : await InScopeAsync(null, services => services.GetRequiredService<ITenantStore>().FindBySlugAsync(tenant.Slug, cancellationToken));
            stored[tenant.Slug] = found;

            // Only for a tenant still to be created: what an existing one's theme has become doesn't stop the server (ADR-0037).
            if (found is null && tenant.Theme is { } theme
                && !await InScopeAsync(null, services => Task.FromResult(services.GetRequiredService<ThemeCatalog>().Has(theme))))
                problems.Add($"{where}: the server has no theme named '{theme}' (AuthServer:Themes).");

            // The scopes its clients may name and the APIs they're for: the file's, and those of the tenant when it exists.
            var existing = found is null
                ? []
                : await InScopeAsync(found, services => services.GetRequiredService<ScopeService>().ListDetailsAsync(cancellationToken));
            var names = (tenant.Scopes ?? []).Select(scope => scope.Name).Concat(existing.Select(scope => scope.Name)).ToHashSet(StringComparer.Ordinal);
            var apis = (tenant.Scopes ?? []).SelectMany(scope => scope.Resources is { Count: > 0 } resources ? resources : [scope.Name])
                .Concat(existing.SelectMany(scope => scope.Resources))
                .ToHashSet(StringComparer.Ordinal);

            // A client that exists is left as it is: what the tenant's scopes have become since it was seeded doesn't matter.
            var clients = found is null
                ? []
                : (await InScopeAsync(found, services => services.GetRequiredService<ClientService>().ListDetailsAsync(cancellationToken)))
                    .Select(client => client.ClientId).ToHashSet(StringComparer.Ordinal);

            foreach (var client in (tenant.Clients ?? []).Where(client => !clients.Contains(client.ClientId)))
            {
                foreach (var scope in (client.Scopes ?? []).Where(scope => !AdminScopes.IsReserved(scope) && !names.Contains(scope)))
                    problems.Add($"{where}, client '{client.ClientId}': the scope '{scope}' is neither one of the file's API scopes for this tenant nor one of the tenant's.");
                if (client.Type is ClientType.Api && !apis.Contains(client.ClientId))
                    problems.Add($"{where}, client '{client.ClientId}': an API client's id is the API it checks tokens for, and no API scope names '{client.ClientId}' as its API.");
            }

            // The password rules read the tenant: one still to be created has its own name and slug, and the length every tenant starts with.
            var checkedAs = found ?? new Tenant { Slug = tenant.Slug, DisplayName = tenant.DisplayName ?? string.Empty };
            foreach (var (user, index) in (tenant.Users ?? []).Select((user, index) => (user, index)))
            {
                var errors = await InScopeAsync(checkedAs, async services =>
                {
                    var users = services.GetRequiredService<UserAdminService>();
                    var all = users.Check(AsNewUser(user)).ToList();
                    if (user.Password is null)
                        return all;

                    // A user who exists keeps their password, whatever the file says: a tenant that asks for longer ones since, or
                    // the rules themselves, never stop a start.
                    if (found is not null && all.Count == 0 && await FindUserAsync(services, user, cancellationToken) is not null)
                        return all;

                    if (await users.PasswordErrorsAsync(AsNewUser(user), user.Password) is { Count: > 0 } codes)
                        all.Add($"its password doesn't meet the server's rules: {string.Join(", ", codes)}.");
                    return all;
                });
                problems.AddRange(errors.Select(error => $"{UserWhere(tenant.Slug, user, index)}: {error}"));
            }
        }

        return problems.Count > 0 ? throw new SeedFileException(problems) : stored;
    }

    private async Task<Tenant> CreateTenantAsync(SeedTenant tenant, Tenant system, Counts counts, CancellationToken cancellationToken)
    {
        var input = new TenantInput(tenant.Slug, tenant.DisplayName ?? string.Empty, tenant.SignUp ?? SignUpMode.Closed, tenant.Theme);
        var result = await InScopeAsync(system, services => services.GetRequiredService<TenantService>().CreateAsync(input, cancellationToken));
        if (result.Succeeded)
        {
            counts.Created++;
            logger.LogInformation("Seeding: created tenant {Tenant} ({TenantId}).", tenant.Slug, result.Value!.Id);
            return result.Value;
        }

        // Created since the check: by an operator, or by another instance starting from the same file.
        if (result.Code == TenantService.SlugTaken.Code
            && await InScopeAsync(null, services => services.GetRequiredService<ITenantStore>().FindBySlugAsync(tenant.Slug, cancellationToken)) is { } found)
        {
            TenantKept(counts, tenant.Slug);
            return found;
        }

        throw Failed($"tenant '{tenant.Slug}'", result.Code, result.Errors);
    }

    private async Task CreateScopeAsync(Tenant tenant, SeedScope scope, Counts counts, CancellationToken cancellationToken)
    {
        var input = new ScopeInput(scope.Name, scope.DisplayName, scope.Description, scope.Resources ?? []);
        var result = await InScopeAsync(tenant, services => services.GetRequiredService<ScopeService>().CreateAsync(input, cancellationToken));

        if (result.Succeeded)
            Created(counts, "API scope", tenant.Slug, scope.Name);
        else if (result.Code == ScopeService.NameTaken.Code)
            Kept(counts, "API scope", tenant.Slug, scope.Name);
        else
            throw Failed($"tenant '{tenant.Slug}', API scope '{scope.Name}'", result.Code, result.Errors);
    }

    private async Task CreateClientAsync(Tenant tenant, SeedClient client, Counts counts, CancellationToken cancellationToken)
    {
        var input = new ClientInput(client.ClientId, client.DisplayName, client.Type, client.RedirectUris ?? [],
            client.PostLogoutRedirectUris ?? [], client.Scopes ?? [], client.HomeUri);
        var result = await InScopeAsync(tenant, services =>
            services.GetRequiredService<ClientService>().CreateWithSecretAsync(input, client.Secret, cancellationToken));

        if (result.Succeeded)
            Created(counts, "client", tenant.Slug, client.ClientId);
        else if (result.Code == ClientService.IdTaken.Code)
            Kept(counts, "client", tenant.Slug, client.ClientId);
        else
            throw Failed($"tenant '{tenant.Slug}', client '{client.ClientId}'", result.Code, result.Errors);
    }

    private async Task CreateUserAsync(Tenant tenant, SeedUser user, int index, Counts counts, CancellationToken cancellationToken)
    {
        var (id, erased, result) = await InScopeAsync(tenant, async services =>
        {
            if (await FindUserAsync(services, user, cancellationToken) is { } found)
                return (found.Id, found.Erased, (AdminResult<User>?)null);

            var users = services.GetRequiredService<UserAdminService>();
            var created = await users.CreateWithPasswordAsync(AsNewUser(user), user.Password, user.EmailVerified, cancellationToken);
            if (created.Code == UserAdminService.EmailTaken.Code && await users.FindByEmailAsync(user.Email) is { } other)
                return (other.Id, false, null);
            return (created.Value?.Id ?? Guid.Empty, false, created);
        });

        if (erased)
            StaysErased(counts, tenant.Slug, id);
        else if (result is null)
            Kept(counts, "user", tenant.Slug, id.ToString());
        else if (result.Succeeded)
            Created(counts, "user", tenant.Slug, id.ToString());
        else if (result.Code == UserAdminService.IdTaken.Code)
            throw Failed(UserWhere(tenant.Slug, user, index), result.Code,
                ["This id belongs to a user of another tenant, who may have been erased: ids are unique on the whole server and never reused."]);
        else
            throw Failed(UserWhere(tenant.Slug, user, index), result.Code, result.Errors);
    }

    // The user of the scope's tenant that an entry names, if they exist.
    private static async Task<(Guid Id, bool Erased)?> FindUserAsync(IServiceProvider services, SeedUser user, CancellationToken cancellationToken)
    {
        var users = services.GetRequiredService<UserAdminService>();
        // By email address, then by the given id: a user of this tenant whose address changed since it was seeded is still found.
        if (await users.FindByEmailAsync(user.Email) is { } existing)
            return (existing.Id, false);
        if (user.Id is { } givenId && await users.FindAsync(givenId) is { } holder)
            return (holder.Id, false);
        // The tenant's queries no longer see an erased user, but their row keeps the id: they stay erased (ADR-0010).
        if (user.Id is { } erasedId && await services.GetRequiredService<IUserErasureStore>().IsErasedAsync(erasedId, cancellationToken))
            return (erasedId, true);
        return null;
    }

    private static NewUser AsNewUser(SeedUser user) =>
        new(user.Email, user.FirstName, user.LastName, user.Language, user.Id, user.Administrator);

    // By position and id: an email address is personal data, and these messages reach the logs.
    private static string UserWhere(string slug, SeedUser user, int index) =>
        $"tenant '{slug}', user {index + 1}" + (user.Id is { } id ? $" (id {id})" : string.Empty);

    private static SeedFileException Failed(string where, string? code, IEnumerable<string> errors) =>
        new([$"{where}: " + (code is null ? string.Empty : $"{code}: ") + string.Join(" ", errors)]);

    // A tenant-owned service works in its scope's tenant: each item gets a scope of its own, so a refused write leaves nothing tracked
    // for the next one. A null tenant is for what no tenant owns (the tenants themselves).
    private async Task<T> InScopeAsync<T>(Tenant? tenant, Func<IServiceProvider, Task<T>> action)
    {
        await using var scope = scopes.CreateAsyncScope();
        if (tenant is not null)
            scope.ServiceProvider.GetRequiredService<TenantContext>().Use(CurrentTenant.From(tenant));
        return await action(scope.ServiceProvider);
    }

    // Keys and ids only: a slug, a scope's name, a client id, a user's id.
    private void Created(Counts counts, string item, string tenant, string key)
    {
        counts.Created++;
        logger.LogInformation("Seeding: created {Item} {Key} in tenant {Tenant}.", item, key, tenant);
    }

    private void Kept(Counts counts, string item, string tenant, string key)
    {
        counts.Kept++;
        logger.LogInformation("Seeding: {Item} {Key} in tenant {Tenant} exists: left as it is, whatever the file says.", item, key, tenant);
    }

    // A warning: the file still lists someone who was erased on purpose, and a start without them would be the same.
    private void StaysErased(Counts counts, string tenant, Guid id)
    {
        counts.Kept++;
        logger.LogWarning(
            "Seeding: user {UserId} in tenant {Tenant} was erased: left erased, since ids are never reused. Take them out of the seed file.",
            id, tenant);
    }

    private void TenantKept(Counts counts, string tenant)
    {
        counts.Kept++;
        logger.LogInformation("Seeding: tenant {Tenant} exists: left as it is, whatever the file says.", tenant);
    }

    private sealed class Counts
    {
        public int Created { get; set; }

        public int Kept { get; set; }
    }
}
