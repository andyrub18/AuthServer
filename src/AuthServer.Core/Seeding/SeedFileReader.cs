using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using AuthServer.Core.ApiScopes;
using AuthServer.Core.Clients;
using AuthServer.Core.Tenancy;
using AuthServer.Core.Users;

namespace AuthServer.Core.Seeding;

/// <summary>
/// A seed file that can't be applied, with every problem found. Problems name items by key (a slug, a scope's name, a client id) or,
/// for users, by position and id: never a secret, a password or an email address.
/// </summary>
public sealed class SeedFileException(IReadOnlyList<string> problems)
    : Exception("The seed file can't be applied (see ADR-0009 and README.md, \"Seeding\"):"
        + string.Concat(problems.Select(problem => Environment.NewLine + "- " + problem)))
{
    public IReadOnlyList<string> Problems { get; } = problems;
}

/// <summary>
/// Reads a seed file (ADR-0009): its JSON, the environment variables its secrets and passwords name, and every rule that needs no
/// database. Unknown members, duplicate members and duplicate items are refused.
/// </summary>
internal static partial class SeedFileReader
{
    private static readonly JsonDocumentOptions Syntax = new()
    {
        CommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    // As the admin API reads JSON, plus comments: a seed file is written by hand.
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        Converters = { new JsonStringEnumConverter(JsonNamingPolicy.SnakeCaseLower, allowIntegerValues: false) },
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        RespectNullableAnnotations = true,
        RespectRequiredConstructorParameters = true,
        AllowDuplicateProperties = false,
        ReadCommentHandling = JsonCommentHandling.Skip,
        AllowTrailingCommas = true,
    };

    /// <summary>Reads <paramref name="json"/>, with its references to environment variables replaced by their values.</summary>
    /// <param name="environment">Reads an environment variable: <see cref="Environment.GetEnvironmentVariable(string)"/> on a server.</param>
    /// <param name="allowLiteralSecrets">Whether secrets and passwords may be written in the file itself: Development and Testing only.</param>
    /// <exception cref="SeedFileException">The file is malformed or breaks a rule.</exception>
    public static SeedFile Read(string json, Func<string, string?> environment, bool allowLiteralSecrets)
    {
        ArgumentNullException.ThrowIfNull(json);
        ArgumentNullException.ThrowIfNull(environment);

        var file = Parse(json);
        var reader = new Reader(environment, allowLiteralSecrets);
        var tenants = file.Tenants.Select(reader.Tenant).ToList();
        return reader.Problems.Count > 0 ? throw new SeedFileException(reader.Problems) : new SeedFile(tenants);
    }

    private static SeedFile Parse(string json)
    {
        try
        {
            // Syntax first, reported by position only: the reader's message can quote a character of a mistyped secret.
            using var _ = JsonDocument.Parse(json, Syntax);
        }
        catch (JsonException exception)
        {
            throw new SeedFileException([$"It isn't valid JSON: line {exception.LineNumber + 1}, position {exception.BytePositionInLine + 1}."]);
        }

        try
        {
            // Shape errors (a member unknown, missing, written twice or of the wrong type) name the member and its place, never its value.
            return JsonSerializer.Deserialize<SeedFile>(json, Json) ?? throw new SeedFileException(["It isn't a seed file: it's null."]);
        }
        catch (JsonException exception)
        {
            throw new SeedFileException([$"It isn't a seed file: {exception.Message}"]);
        }
    }

    // ${NAME}, the whole value: \z, since $ would also match before a final line break.
    [GeneratedRegex(@"^\$\{([A-Za-z_][A-Za-z0-9_]*)\}\z")]
    private static partial Regex Reference();

    private sealed class Reader(Func<string, string?> environment, bool allowLiteralSecrets)
    {
        private readonly HashSet<string> _slugs = new(StringComparer.Ordinal);
        private readonly Dictionary<Guid, string> _userIds = [];

        public List<string> Problems { get; } = [];

        public SeedTenant Tenant(SeedTenant tenant)
        {
            if (tenant is null)
            {
                Problems.Add("A tenant is null.");
                return tenant!;
            }

            var where = $"tenant '{tenant.Slug}'";
            Key(where, "slug", tenant.Slug);
            if (tenant.Slug == Core.Tenancy.Tenant.SystemSlug)
            {
                if (tenant.DisplayName is not null || tenant.SignUp is not null || tenant.Theme is not null)
                    Problems.Add($"{where}: the operators' tenant's settings aren't seeded. Remove its displayName, signUp and theme.");
            }
            else
            {
                Problems.AddRange(TenantService.Validate(tenant.Slug, tenant.DisplayName ?? string.Empty).Select(error => $"{where}: {error}"));
            }

            if (!_slugs.Add(tenant.Slug))
                Problems.Add($"{where} is listed twice.");

            var scopes = (tenant.Scopes ?? []).ToList();
            Scopes(where, scopes);
            var clients = (tenant.Clients ?? []).Select(client => Client(tenant.Slug, client)).ToList();
            var users = (tenant.Users ?? []).Select((user, index) => User(tenant.Slug, user, index)).ToList();
            return tenant with { Scopes = scopes, Clients = clients, Users = users };
        }

        private void Scopes(string tenantWhere, List<SeedScope> scopes)
        {
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var scope in scopes)
            {
                if (scope is null)
                {
                    Problems.Add($"{tenantWhere}: an API scope is null.");
                    continue;
                }

                var where = $"{tenantWhere}, API scope '{scope.Name}'";
                Key(where, "name", scope.Name);
                NoNulls(where, "resources", scope.Resources);
                if (ScopeService.NameError(scope.Name, scope.Resources ?? []) is { } error)
                    Problems.Add($"{where}: {error}");
                if (scope.Name.Any(char.IsWhiteSpace))
                    Problems.Add($"{where}: a scope's name has no spaces: requests list scopes separated by spaces.");
                if (!names.Add(scope.Name))
                    Problems.Add($"{where} is listed twice.");
            }
        }

        private readonly Dictionary<string, HashSet<string>> _clientIds = new(StringComparer.Ordinal);

        private SeedClient Client(string slug, SeedClient client)
        {
            if (client is null)
            {
                Problems.Add($"tenant '{slug}': a client is null.");
                return client!;
            }

            var where = $"tenant '{slug}', client '{client.ClientId}'";
            Key(where, "clientId", client.ClientId);
            NoNulls(where, "redirectUris", client.RedirectUris);
            NoNulls(where, "postLogoutRedirectUris", client.PostLogoutRedirectUris);
            NoNulls(where, "scopes", client.Scopes);

            var scopes = client.Scopes ?? [];
            Problems.AddRange(ClientService.Validate(
                    client.Type, client.ClientId, client.RedirectUris ?? [], client.PostLogoutRedirectUris ?? [], scopes, client.HomeUri)
                .Select(error => $"{where}: {error}"));
            if (string.IsNullOrWhiteSpace(client.DisplayName))
                Problems.Add($"{where}: a display name is required.");
            if (scopes.Contains(AdminScopes.TenantsManage) && slug != Core.Tenancy.Tenant.SystemSlug)
                Problems.Add($"{where}: '{AdminScopes.TenantsManage}' manages tenants: only the operators' service clients may hold it.");

            if (!_clientIds.TryGetValue(slug, out var clientIds))
                _clientIds[slug] = clientIds = new HashSet<string>(StringComparer.Ordinal);
            if (!clientIds.Add(client.ClientId))
                Problems.Add($"{where} is listed twice.");

            if (!Expand(where, "secret", client.Secret, out var secret))
                return client;
            if (ClientService.GivenSecretError(client.Type, secret) is { } secretError)
                Problems.Add($"{where}: {secretError}");
            return client with { Secret = secret };
        }

        private readonly Dictionary<string, Dictionary<string, int>> _emails = new(StringComparer.Ordinal);

        private SeedUser User(string slug, SeedUser user, int index)
        {
            // By position and id: an email address is personal data, and this message reaches the logs.
            var where = $"tenant '{slug}', user {index + 1}" + (user?.Id is { } id ? $" (id {id})" : string.Empty);
            if (user is null)
            {
                Problems.Add($"{where}: it's null.");
                return user!;
            }

            Key(where, "email", user.Email);
            Problems.AddRange(UserAdminService.Validate(user.Email, user.FirstName, user.LastName, user.Language, user.Id)
                .Select(error => $"{where}: {error}"));

            // Identity compares addresses in upper case.
            if (!_emails.TryGetValue(slug, out var emails))
                _emails[slug] = emails = new Dictionary<string, int>(StringComparer.Ordinal);
            if (!emails.TryAdd(user.Email.ToUpperInvariant(), index + 1))
                Problems.Add($"{where}: it has the same email address as user {emails[user.Email.ToUpperInvariant()]}.");

            // Ids are unique on the whole server, so in the whole file.
            if (user.Id is { } givenId && !_userIds.TryAdd(givenId, $"tenant '{slug}', user {index + 1}"))
                Problems.Add($"{where}: the same id is given to {_userIds[givenId]}.");

            // ADR-0020: a password set before the address is proven would survive its owner's confirmation (ADR-0019), so whoever
            // writes one vouches for the address.
            if (user.Password is not null && !user.EmailVerified)
                Problems.Add($"{where}: a user with a password needs \"emailVerified\": true; leave the password out to invite them instead.");

            return Expand(where, "password", user.Password, out var password) ? user with { Password = password } : user;
        }

        // A key is compared as written: spaces around it would make each start look for an item that never matches.
        private void Key(string where, string member, string value)
        {
            if (value.Length == 0 || value.Trim().Length != value.Length)
                Problems.Add($"{where}: its {member} is empty or has spaces around it.");
        }

        private void NoNulls(string where, string member, IReadOnlyList<string>? values)
        {
            if (values?.Contains(null!) == true)
                Problems.Add($"{where}: {member} holds a null.");
        }

        // A secret or a password: ${NAME} is replaced by that environment variable; a value written out is allowed in Development and
        // Testing only. Messages name the member and the variable, never a value.
        private bool Expand(string where, string member, string? value, out string? expanded)
        {
            expanded = value;
            if (value is null)
                return true;

            if (Reference().Match(value) is { Success: true } reference)
            {
                var name = reference.Groups[1].Value;
                expanded = environment(name);
                if (!string.IsNullOrEmpty(expanded))
                    return true;

                Problems.Add($"{where}: its {member} is the environment variable {name}, which isn't set.");
                return false;
            }

            if (value.Contains("${", StringComparison.Ordinal))
            {
                Problems.Add($"{where}: its {member} must be a whole reference to an environment variable, such as ${{NAME}}: " +
                    "letters, digits and underscores, nothing around it.");
                return false;
            }

            if (allowLiteralSecrets)
                return true;

            Problems.Add($"{where}: its {member} is written in the file. Outside Development and Testing, give it as a reference to an " +
                "environment variable, such as ${NAME}.");
            return false;
        }
    }
}
