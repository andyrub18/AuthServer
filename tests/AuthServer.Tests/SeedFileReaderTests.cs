using AuthServer.Core.Clients;
using AuthServer.Core.Seeding;
using AuthServer.Core.Tenancy;

namespace AuthServer.Tests;

/// <summary>
/// A seed file (ADR-0009) is read whole before anything is written: its shape, the environment variables it names, and the rules that
/// need no database. Its problems name items by key, and users by position: never a secret, a password or an email address.
/// </summary>
public sealed class SeedFileReaderTests
{
    private const string Secret = "Zq7-a-secret-of-forty-characters-0123456";
    private const string Password = "Seed-Passw0rd";

    private static readonly Dictionary<string, string> Environment = new()
    {
        ["ACME_WEB_SECRET"] = Secret,
        ["ACME_PASSWORD"] = Password,
        ["EMPTY"] = "",
    };

    [Fact]
    public void A_seed_file_is_read_with_its_references_replaced_by_the_environment()
    {
        var file = Read("""
            {
              // Comments are allowed: the file is written by hand.
              "tenants": [
                {
                  "slug": "acme",
                  "displayName": "Acme",
                  "signUp": "open",
                  "scopes": [{ "name": "orders-api", "resources": ["orders"] }],
                  "clients": [
                    {
                      "clientId": "acme-web", "displayName": "Acme", "type": "confidential", "secret": "${ACME_WEB_SECRET}",
                      "redirectUris": ["https://app.acme.test/signin-oidc"], "scopes": ["orders-api"]
                    },
                    { "clientId": "acme-spa", "displayName": "Acme SPA", "type": "public", "redirectUris": ["https://spa.acme.test/cb"] }
                  ],
                  "users": [
                    {
                      "id": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07", "email": "ada@acme.test", "firstName": "Ada", "language": "fr",
                      "password": "${ACME_PASSWORD}", "emailVerified": true, "administrator": true
                    },
                    { "email": "bob@acme.test" },
                  ]
                }
              ]
            }
            """);

        var tenant = Assert.Single(file.Tenants);
        Assert.Equal(("acme", "Acme", SignUpMode.Open), (tenant.Slug, tenant.DisplayName, tenant.SignUp));
        Assert.Equal(["orders"], Assert.Single(tenant.Scopes!).Resources);
        Assert.Equal(Secret, tenant.Clients![0].Secret);
        Assert.Equal(ClientType.Confidential, tenant.Clients[0].Type);
        Assert.Null(tenant.Clients[1].Secret);
        Assert.Equal(Password, tenant.Users![0].Password);
        Assert.Equal(Guid.Parse("0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07"), tenant.Users[0].Id);
        Assert.True(tenant.Users[0].EmailVerified && tenant.Users[0].Administrator);
        Assert.Equal((null, false, false), (tenant.Users[1].Password, tenant.Users[1].EmailVerified, tenant.Users[1].Administrator));
    }

    [Fact]
    public void References_are_read_in_secrets_and_passwords_only()
    {
        var file = Read(Tenant("""{ "clientId": "acme-web", "displayName": "${ACME_WEB_SECRET}", "type": "service", "secret": "${ACME_WEB_SECRET}" }"""));

        var client = Assert.Single(Assert.Single(file.Tenants).Clients!);
        Assert.Equal("${ACME_WEB_SECRET}", client.DisplayName);
        Assert.Equal(Secret, client.Secret);
    }

    [Theory]
    [InlineData("${UNSET_VARIABLE}", "UNSET_VARIABLE")]
    [InlineData("${EMPTY}", "EMPTY")]
    public void A_secret_naming_an_unset_variable_stops_startup_and_names_the_variable(string reference, string variable)
    {
        var problem = Assert.Single(Problems(Tenant($$"""{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": "{{reference}}" }""")));

        Assert.Equal($"tenant 'acme', client 'acme-web': its secret is the environment variable {variable}, which isn't set.", problem);
    }

    [Theory]
    [InlineData("prefix-${ACME_WEB_SECRET}")]
    [InlineData("${ACME_WEB_SECRET}-suffix")]
    [InlineData("${1_STARTS_WITH_A_DIGIT}")]
    [InlineData("${ACME-WEB-SECRET}")]
    [InlineData("${ACME_WEB_SECRET}\n")]
    public void A_secret_that_is_not_a_whole_reference_is_refused(string value)
    {
        var json = Tenant($$"""{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": {{System.Text.Json.JsonSerializer.Serialize(value)}} }""");

        // Even where a secret written in the file is allowed: a half reference is a mistake, not a secret.
        var problem = Assert.Single(Problems(json, allowLiterals: true));

        Assert.Contains("must be a whole reference to an environment variable", problem);
    }

    [Fact]
    public void Outside_development_and_testing_secrets_and_passwords_written_in_the_file_are_refused()
    {
        var json = Tenant(
            clients: $$"""{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": "{{Secret}}" }""",
            users: $$"""{ "email": "ada@acme.test", "password": "{{Password}}", "emailVerified": true }""");

        var problems = Problems(json, allowLiterals: false);

        Assert.Equal(2, problems.Count);
        Assert.Contains("tenant 'acme', client 'acme-web': its secret is written in the file.", problems[0]);
        Assert.Contains("tenant 'acme', user 1: its password is written in the file.", problems[1]);
        Assert.DoesNotContain(problems, problem => problem.Contains(Secret, StringComparison.Ordinal) || problem.Contains(Password, StringComparison.Ordinal));
    }

    [Fact]
    public void In_development_and_testing_a_secret_written_in_the_file_is_read_as_it_is()
    {
        var file = Read(Tenant($$"""{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": "{{Secret}}" }"""), allowLiterals: true);

        Assert.Equal(Secret, Assert.Single(Assert.Single(file.Tenants).Clients!).Secret);
    }

    [Theory]
    [InlineData("""{ "tenants": [{ "slug": "acme", "displayName": "Acme", "sign_up": "open" }] }""", "sign_up")]
    [InlineData("""{ "tenants": [{ "slug": "acme", "displayName": "Acme" }], "realm": "acme" }""", "realm")]
    [InlineData("""{ "tenants": [{ "slug": "acme", "displayName": "Acme", "clients": [{ "clientId": "c", "displayName": "C", "type": "public", "redirectUri": "https://c.test/cb" }] }] }""", "redirectUri")]
    public void Unknown_members_are_refused_rather_than_ignored(string json, string member)
    {
        var problem = Assert.Single(Problems(json));

        Assert.Contains($"'{member}'", problem);
    }

    [Fact]
    public void A_member_written_twice_is_refused()
    {
        var problem = Assert.Single(Problems(Tenant(
            """{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": "${ACME_WEB_SECRET}", "secret": "${ACME_PASSWORD}" }""")));

        Assert.StartsWith("It isn't a seed file", problem);
        Assert.Contains("'secret'", problem);
        Assert.DoesNotContain(Secret, problem, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{ "tenants": [{ "displayName": "Acme" }] }""", "slug")]
    [InlineData("""{ "tenants": [{ "slug": "acme", "displayName": "Acme", "clients": [{ "clientId": "c", "displayName": "C" }] }] }""", "type")]
    [InlineData("""{ "tenants": [{ "slug": "acme", "displayName": "Acme", "users": [{ "firstName": "Ada" }] }] }""", "email")]
    [InlineData("""{ "tenants": [{ "slug": "acme", "displayName": "Acme", "clients": [{ "clientId": "c", "displayName": "C", "type": "superuser" }] }] }""", "Type")]
    [InlineData("""{ "tenants": [{ "slug": null, "displayName": "Acme" }] }""", "Slug")]
    public void Missing_or_malformed_members_are_refused(string json, string member)
    {
        var problem = Assert.Single(Problems(json));

        Assert.StartsWith("It isn't a seed file", problem);
        Assert.Contains(member, problem, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Malformed_json_is_reported_by_position_without_quoting_the_file()
    {
        var problem = Assert.Single(Problems(Tenant("""{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": Zq7unquoted }""")));

        Assert.StartsWith("It isn't valid JSON: line", problem);
        Assert.DoesNotContain("Zq", problem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_null_item_is_refused()
    {
        var problem = Assert.Single(Problems(Tenant(clients: "null")));

        Assert.Equal("tenant 'acme': a client is null.", problem);
    }

    [Fact]
    public void The_operators_tenant_takes_clients_and_users_but_no_settings()
    {
        var file = Read("""
            { "tenants": [{ "slug": "system", "clients": [{ "clientId": "ops", "displayName": "Ops", "type": "service", "secret": "${ACME_WEB_SECRET}", "scopes": ["admin.tenants.manage"] }] }] }
            """);
        Assert.Equal("system", Assert.Single(file.Tenants).Slug);

        var problem = Assert.Single(Problems("""{ "tenants": [{ "slug": "system", "displayName": "Operators", "signUp": "open", "theme": "harbor" }] }"""));
        Assert.Equal("tenant 'system': the operators' tenant's settings aren't seeded. Remove its displayName, signUp and theme.", problem);
    }

    [Theory]
    [InlineData("""{ "slug": "Acme", "displayName": "Acme" }""", "A slug has 2 to 63 characters")]
    [InlineData("""{ "slug": "acme" }""", "A display name is required.")]
    [InlineData("""{ "slug": " acme", "displayName": "Acme" }""", "its slug is empty or has spaces around it")]
    public void A_tenant_follows_the_rules_of_the_console(string tenant, string expected)
    {
        Assert.Contains(Problems($$"""{ "tenants": [{{tenant}}] }"""), problem => problem.Contains(expected, StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("""{ "name": "openid" }""", "standard OpenID Connect scope")]
    [InlineData("""{ "name": "admin.everything" }""", "reserved for the admin API")]
    [InlineData("""{ "name": "orders", "resources": ["authserver-admin"] }""", "is the admin API")]
    [InlineData("""{ "name": "orders read" }""", "a scope's name has no spaces")]
    public void An_api_scope_follows_the_rules_of_the_console(string scope, string expected)
    {
        var problem = Assert.Single(Problems(Tenant(scopes: scope)));

        Assert.Contains(expected, problem);
    }

    [Theory]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "public", "secret": "${ACME_WEB_SECRET}", "redirectUris": ["https://c.test/cb"] }""",
        "A public client has no secret.")]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "confidential", "redirectUris": ["https://c.test/cb"] }""",
        "A secret is required")]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "service", "secret": "${SHORT}" }""",
        "A secret has at least 32 characters.")]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "confidential", "secret": "${ACME_WEB_SECRET}", "redirectUris": ["https://c.test/cb"], "scopes": ["admin.users.read"] }""",
        "Only service clients may call the admin API.")]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "service", "secret": "${ACME_WEB_SECRET}", "scopes": ["admin.tenants.manage"] }""",
        "only the operators' service clients may hold it")]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "service", "secret": "${ACME_WEB_SECRET}", "scopes": ["admin.root"] }""",
        "'admin.root' is not an admin API scope.")]
    [InlineData("""{ "clientId": "c", "displayName": " ", "type": "service", "secret": "${ACME_WEB_SECRET}" }""",
        "a display name is required")]
    [InlineData("""{ "clientId": "c", "displayName": "C", "type": "public", "redirectUris": ["javascript:alert(1)"] }""",
        "must use https, http, or an app's own scheme")]
    [InlineData("""{ "clientId": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07", "displayName": "C", "type": "service", "secret": "${ACME_WEB_SECRET}" }""",
        "A client id can't be a GUID")]
    public void A_client_follows_the_rules_of_the_console_with_a_secret_of_its_own(string client, string expected)
    {
        var problem = Assert.Single(Problems(Tenant(client), new Dictionary<string, string>(Environment) { ["SHORT"] = "0123456789" }));

        Assert.Contains(expected, problem);
        Assert.DoesNotContain(Secret, problem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_seeded_secret_of_32_characters_such_as_a_guid_is_enough()
    {
        var file = Read(
            Tenant("""{ "clientId": "c", "displayName": "C", "type": "service", "secret": "${GUID}" }"""),
            new Dictionary<string, string> { ["GUID"] = Guid.NewGuid().ToString("N") });

        Assert.Equal(32, Assert.Single(Assert.Single(file.Tenants).Clients!).Secret!.Length);
    }

    [Fact]
    public void Items_listed_twice_are_refused()
    {
        var problems = Problems("""
            {
              "tenants": [
                {
                  "slug": "acme", "displayName": "Acme",
                  "scopes": [{ "name": "orders" }, { "name": "orders" }],
                  "clients": [
                    { "clientId": "c", "displayName": "C", "type": "service", "secret": "${ACME_WEB_SECRET}" },
                    { "clientId": "c", "displayName": "C again", "type": "service", "secret": "${ACME_WEB_SECRET}" }
                  ],
                  "users": [
                    { "email": "ada@acme.test", "id": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07" },
                    { "email": "ADA@acme.test" }
                  ]
                },
                {
                  "slug": "acme", "displayName": "Acme twice",
                  "users": [{ "email": "eve@acme.test", "id": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07" }]
                }
              ]
            }
            """);

        Assert.Equal(
            [
                "tenant 'acme', API scope 'orders' is listed twice.",
                "tenant 'acme', client 'c' is listed twice.",
                "tenant 'acme', user 2: it has the same email address as user 1.",
                "tenant 'acme' is listed twice.",
                "tenant 'acme', user 1 (id 0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07): the same id is given to tenant 'acme', user 1.",
            ],
            problems);
    }

    [Fact]
    public void A_user_is_named_by_position_and_id_never_by_email_address()
    {
        var problems = Problems(Tenant(users: """
            { "email": "ada@acme.test" },
            { "email": "bob@acme.test", "id": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07", "language": "not a language" },
            { "email": "not an address" }
            """));

        Assert.Equal(
            [
                "tenant 'acme', user 2 (id 0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07): The language must be a language tag such as 'fr', 'ht' or 'en-US'.",
                "tenant 'acme', user 3: The email address is not valid.",
            ],
            problems);
    }

    [Theory]
    [InlineData("""{ "email": "ada@acme.test", "password": "${ACME_PASSWORD}" }""")]
    [InlineData("""{ "email": "ada@acme.test", "password": "${ACME_PASSWORD}", "emailVerified": false }""")]
    public void A_password_without_a_verified_address_is_refused(string user)
    {
        var problem = Assert.Single(Problems(Tenant(users: user)));

        Assert.Equal("tenant 'acme', user 1: a user with a password needs \"emailVerified\": true; leave the password out to invite them instead.", problem);
    }

    [Fact]
    public void A_password_written_in_the_file_needs_a_verified_address_in_development_too()
    {
        var problem = Assert.Single(Problems(Tenant(users: """{ "email": "ada@acme.test", "password": "Seed-Passw0rd" }"""), allowLiterals: true));

        Assert.StartsWith("tenant 'acme', user 1: a user with a password needs \"emailVerified\": true", problem);
        Assert.DoesNotContain("Seed-Passw0rd", problem, StringComparison.Ordinal);
    }

    [Fact]
    public void A_password_with_a_verified_address_and_users_without_a_password_are_accepted()
    {
        var file = Read(Tenant(users: """
            { "email": "ada@acme.test", "password": "${ACME_PASSWORD}", "emailVerified": true },
            { "email": "bob@acme.test" },
            { "email": "eve@acme.test", "emailVerified": true },
            { "email": "joe@acme.test", "password": null }
            """));

        Assert.Equal(4, Assert.Single(file.Tenants).Users!.Count);
    }

    [Fact]
    public void Every_problem_is_reported_at_once()
    {
        var problems = Problems(Tenant(
            clients: """{ "clientId": "c", "displayName": "C", "type": "service", "secret": "${UNSET_VARIABLE}" }""",
            users: """{ "email": "ada@acme.test", "id": "00000000-0000-0000-0000-000000000000" }"""));

        Assert.Equal(2, problems.Count);
    }

    [Fact]
    public void A_read_client_or_user_never_prints_its_secret_or_address()
    {
        var tenant = Assert.Single(Read(Tenant(
            clients: """{ "clientId": "acme-web", "displayName": "Acme", "type": "service", "secret": "${ACME_WEB_SECRET}" }""",
            users: """{ "email": "ada@acme.test", "password": "${ACME_PASSWORD}", "emailVerified": true }""")).Tenants);

        var printed = $"{tenant.Clients![0]} {tenant.Users![0]} {tenant}";

        Assert.DoesNotContain(Secret, printed, StringComparison.Ordinal);
        Assert.DoesNotContain(Password, printed, StringComparison.Ordinal);
        Assert.DoesNotContain("ada@acme.test", printed, StringComparison.Ordinal);
    }

    [Fact]
    public void The_contract_suites_seed_file_reads_with_the_secrets_the_suite_holds()
    {
        var json = File.ReadAllText(Path.Combine(RepositoryRoot(), "deploy", "seed", "contract-suite.json"));

        var file = Read(json, new Dictionary<string, string>
        {
            ["AUTHSERVER_CONTRACT_CLIENT_SECRET"] = Guid.NewGuid().ToString("N"),
            ["AUTHSERVER_CONTRACT_OPERATOR_CLIENT_SECRET"] = Guid.NewGuid().ToString("N"),
        });

        Assert.Equal(["contract", "system"], file.Tenants.Select(tenant => tenant.Slug));
        Assert.All(file.Tenants.SelectMany(tenant => tenant.Clients ?? []), client => Assert.Equal(ClientType.Service, client.Type));
    }

    private static string RepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "AuthServer.slnx")))
                return directory.FullName;
        }

        throw new InvalidOperationException("The repository's root wasn't found above the test assembly.");
    }

    private static string Tenant(string? clients = null, string? users = null, string? scopes = null) =>
        $$"""{ "tenants": [{ "slug": "acme", "displayName": "Acme", "scopes": [{{scopes}}], "clients": [{{clients}}], "users": [{{users}}] }] }""";

    private static SeedFile Read(string json, IReadOnlyDictionary<string, string>? environment = null, bool allowLiterals = false)
    {
        environment ??= Environment;
        return SeedFileReader.Read(json, name => environment.GetValueOrDefault(name), allowLiterals);
    }

    private static List<string> Problems(string json, IReadOnlyDictionary<string, string>? environment = null, bool allowLiterals = false) =>
        [.. Assert.Throws<SeedFileException>(() => Read(json, environment, allowLiterals)).Problems];
}
