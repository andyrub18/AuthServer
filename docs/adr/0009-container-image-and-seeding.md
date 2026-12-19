# ADR-0009: A container image and startup seeding

- **Status:** Accepted, amended by [ADR-0010](0010-seeding-and-tenants-changes.md) and [ADR-0020](0020-seeded-passwords-need-a-verified-address.md)
- **Date:** 2026-12-15
- **Deciders:** Project owner
- **Related:** [ADR-0008](0008-contract-suite.md) (its first follow-up), [ADR-0001](0001-tenancy-model.md),
  [ADR-0004](0004-admin-api-and-service-clients.md), [ADR-0006](0006-audit-events.md),
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md); [vision](../vision.md) section 4 ("Fixed user ids for development data")
  and section 6 ("Health endpoints, OpenTelemetry, a container image")

## Context

- **How a consumer starts its identity provider today.** The first consumer's adapter tests start a pinned Keycloak image with
  Testcontainers, mount a realm file, and wait on Keycloak's health endpoint. The realm file holds:
  - a confidential client for the product's back end, whose secret comes from an environment variable at import;
  - users with passwords, for sign-in tests.

  The consumer's plans add a service client that manages users through the admin API.

  Keycloak imports a realm only when it doesn't exist yet, so a changed file needs the data volume deleted. The consumer's own
  docs warn about that.
- **What AuthServer has:**
  - no image and no health endpoint;
  - at startup, only the `system` tenant and an optional bootstrap administrator (`AuthServer:Bootstrap`);
  - service clients with admin scopes come only from the console: the admin API never grants an admin scope (ADR-0007). So a
    fresh server can't be driven over HTTP until someone opens the console. That's the chicken-and-egg seeding has to break.
- **What ADR-0008 left open:** the contract suite runs against a remote server given a tenant and service clients with known secrets.
  No CI run against a separately started server exists yet, for want of both an image and a way to seed it.
- **Constraints:**
  - OpenIddict 7.10.1 refuses requests that aren't HTTPS (ID2083) unless `DisableTransportSecurityRequirement()` is called, and
    CLAUDE.md rule 2 forbids turning off an OpenIddict check.
  - The server refuses to start as a database superuser or a `BYPASSRLS` role (ADR-0001).
  - Outside Development it requires `AuthServer:PublicOrigin`.
  - Sign-in requires a confirmed email address.
- **The owner chose on 2026-12-15:**
  - HTTPS only: a certificate given by the deployer, a throwaway one in tests;
  - seeding creates what's missing and never changes or deletes what exists;
  - an image built in CI and checked with the contract suite, with publishing deferred to the first release;
  - seeding allowed in every environment, with secrets and passwords by environment variable reference.

## Decision

**The repository builds a container image of the standalone server, which serves HTTPS with a certificate it's given. Any server,
standalone or embedded, can read a seed file at startup that creates the tenants, API scopes, clients and users it lists when they
don't exist yet. Secrets and passwords come from environment variables named in the file.**

### The seed file

- **Where:** `AuthServer:Seed:Path` names a JSON file. `InitializeAuthServerAsync` reads it after the `system` tenant and the
  bootstrap administrator, so an app that embeds AuthServer can seed too. Without the setting, nothing is seeded.
- **Format:** JSON read with System.Text.Json: camelCase, enums as lower snake_case strings, unknown members refused, as in the
  admin API. No new package.

  ```json
  {
    "tenants": [
      {
        "slug": "acme",
        "displayName": "Acme",
        "signUp": "closed",
        "scopes": [{ "name": "orders-api", "displayName": "Orders API" }],
        "clients": [
          {
            "clientId": "acme-web", "displayName": "Acme", "type": "confidential", "secret": "${ACME_WEB_SECRET}",
            "redirectUris": ["https://app.acme.test/signin-oidc"], "postLogoutRedirectUris": ["https://app.acme.test/signout-callback-oidc"]
          },
          { "clientId": "acme-admin", "displayName": "Acme back end", "type": "service", "secret": "${ACME_ADMIN_SECRET}", "scopes": ["admin.users.manage"] }
        ],
        "users": [
          {
            "id": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07", "email": "admin@acme.test", "firstName": "Ada", "lastName": "Admin",
            "language": "fr", "password": "${ACME_ADMIN_PASSWORD}", "emailVerified": true, "administrator": true
          }
        ]
      },
      {
        "slug": "system",
        "clients": [{ "clientId": "operators", "displayName": "Operators", "type": "service", "secret": "${OPERATORS_SECRET}", "scopes": ["admin.tenants.manage"] }]
      }
    ]
  }
  ```

- **What it holds:**
  - **Tenants:** slug, display name and sign-up mode. The `system` tenant can hold clients and users, but not settings: a
    `displayName` or `signUp` on it is refused.
  - **API scopes:** name, display name, description and resources.
  - **Clients of every type:** client id, display name, type, secret, redirect URIs, post-logout redirect URIs, home URL and
    scopes. Admin scopes are allowed on service clients: a seed file is operators' configuration, like the console, not a
    product's back end (ADR-0007).
  - **Users:** an optional given id (it becomes `sub`), email, names, language, an optional password, whether the address is
    verified, and the tenant's administrator flag.
  - A user without a password is invited: seeding sends no email. One with a password needs `emailVerified` to sign in.
- **Secrets by reference:**
  - A client's `secret` and a user's `password` may be written as `${NAME}`: the whole value, a name of letters, digits and
    underscores. The server replaces it with that environment variable at startup.
  - An unset or empty variable stops startup, naming the variable, never a value.
  - A literal secret or password in the file is refused outside the Development and Testing environments.
  - References are read in these two members only. Elsewhere, `${…}` is plain text.
  - A seeded secret is at least 32 characters long, a GUID's hex digits included. Public clients have none; every other type
    must have one.
- **Create what's missing, change nothing:**
  - An item is found by its key: a tenant by slug, an API scope by name, a client by client id, a user by email address in its
    tenant.
  - A missing item is created. A found one is left as it is, whatever the file says, and logged at Information level, by key and
    id only.
  - Nothing is ever deleted.
  - A user's given id that is already taken, by an erased user (ADR-0007) or by a user in another tenant, stops startup
    (`user.id_taken`).
  - Changes to existing items go through the console or the admin API.
- **Order and checks:**
  - The whole file is checked before anything is written: its shape, the references, and the rules the services already apply
    (slug format, client rules, admin scopes on service clients only, a client's scopes listed or existing).
  - Then each tenant is seeded in its own scope, with the tenant set as the current one (`TenantContext.Use`): tenant, API
    scopes, clients, users.
  - Items are created one at a time, through the same Core services as the console (`TenantService`, `ScopeService`,
    `ClientService` with a given secret, Identity's `UserManager`), with no transaction around the file.
  - When an item fails, for a reason only the database can show (a taken id), startup stops and names the item by its key. Once
    the file is fixed, a restart creates the rest, since what exists is left as it is.
- **Audit and logs:**
  - Each creation records its usual event (`tenant.created`, `api_scope.created`, `client.created`, `user.created`) with the actor
    `system` (ADR-0006).
  - Logs name tenants, clients and users by slug, client id and id: never an email address, a secret or a password (CLAUDE.md
    rule 7).

### Health endpoints (standalone server)

- **The endpoints:** `/health/live` answers 200 while the process runs. `/health/ready` answers 200 once startup finished and
  the database answers.
- **How they're built:** ASP.NET Core's health checks, from the shared framework, with a small check of our own that the database
  answers (`CanConnectAsync`). No package.
- **What they answer:** `Healthy` or `Unhealthy`, nothing more. They're outside `/t/{slug}` and never redirected to HTTPS, so a
  probe over the HTTP port works behind a proxy.
- **Only in the standalone server:** an app that embeds AuthServer has its own.

### The image

- **Build:** a `Dockerfile` at the repository root.
  - Build stage: `mcr.microsoft.com/dotnet/sdk:10.0` publishes `AuthServer.Host`.
  - Runtime: `mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled-extra`, which has no shell and no package manager, runs as the
    non-root `app` user, and carries ICU for the pages' languages (step 4).
  - Both base images are pinned by digest and updated by pull request.
  - A `.dockerignore` keeps `bin`, `obj`, tests, user-secrets and certificates out of the build context.
- **Ports:**
  - HTTP on 8080, for a TLS proxy in front.
  - HTTPS on 8443 when `ASPNETCORE_HTTPS_PORTS=8443` and a certificate are given through ASP.NET Core's own settings
    (`Kestrel__Certificates__Default__Path`, with `__KeyPath` for PEM or `__Password` for PFX).
  - The image serves HTTPS itself or sits behind a proxy. OpenIddict's transport check stays on, so the protocol endpoints refuse
    plain HTTP that no trusted proxy vouches for.
- **Behind a proxy:**
  - The standalone server reads `ForwardedHeaders:KnownProxies` and `ForwardedHeaders:KnownNetworks` (not under `AuthServer`),
    and applies `X-Forwarded-For` and `X-Forwarded-Proto` from those addresses only.
  - The README warns against `ASPNETCORE_FORWARDEDHEADERS_ENABLED`, which trusts every sender.
- **Configuration:**
  - All configuration comes from environment variables or mounted files: the connection string, the credential mode and its
    certificates, `PublicOrigin`, SMTP, and the seed file's path.
  - Nothing secret is baked into the image.
  - The database role is the deployer's, created as `deploy/postgres/init` shows: never a superuser.
  - Migrations run at startup only with `Database:ApplyMigrationsOnStartup`, as today.

### CI

A second job, beside the build and tests, on every pull request and on `main`:

1. Builds the image.
2. Starts PostgreSQL with `deploy/postgres/init`, and Mailpit as the mail sink (MIT).
3. Makes a throwaway certificate for `localhost` and trusts it on the runner.
4. Starts the image over HTTPS:
   - in `Production`, with `Ephemeral` credentials and migrations at startup;
   - with `deploy/seed/contract-suite.json`, which holds the contract suite's tenant, its service client, and an operators'
     client in `system`;
   - with every secret generated for the run.
5. Waits on `/health/ready`, then runs the contract suite remotely (ADR-0008) with the same secrets.

This is the run against a separately started server that ADR-0008 left as a follow-up. It checks the image, the seeding and the
contract in one go.

## Consequences

### Positive

- **A consumer starts AuthServer as it starts Keycloak:** a pinned image, a seed file with secrets from variables, a health
  endpoint to wait on. Their adapter tests run against the real thing.
- **Development environments start with data:** tenants, clients and users with fixed ids, without clicking through the console.
- **Adding a client or a user to the file and restarting adds it,** without wiping data. Keycloak's import can't do that.
- **The contract suite finally runs against a separately started server in CI,** with HTTPS, a real seed and a real mail sink.
- **Rule 2 holds:** no HTTP mode, and no OpenIddict check turned off.

### Negative / costs

- **Consumers' tests handle a certificate.** They make a throwaway one, mount it, and trust it in their HTTP clients and their
  OpenID Connect handler's backchannel: about twenty lines, which the README shows. Keycloak's HTTP mode spared them that.
- **A seed file never updates what exists.** A changed secret or name in the file has no effect on an existing client or user.
  The README says so, and a log line names each item left as it is.
- **No transaction around the file:** a failure partway leaves the items created before it. A restart after the fix completes it.
- **`PublicOrigin` must be known before startup,** so tests that follow emailed links bind a fixed host port, or set `PublicOrigin`
  to the address they map.
- **CI takes longer:** an image build and three containers. It's a separate job, so it runs beside the tests.
- **Seeding can create administrators and admin-scoped clients:** whoever controls the file and the variables controls the server.
  That's already true of the configuration and the bootstrap administrator.

### Follow-ups

- [ ] Publish the image to GitHub Container Registry with the first release, with version tags, an SBOM and a signature.
- [ ] A way to run the migrations alone (a command or an EF Core bundle), so production doesn't migrate at startup.
- [ ] Dependabot, or similar, for the base images' digests and the CI actions.
- [ ] OpenTelemetry (vision, section 6).
- [ ] The first consumer's own seed file and fixture: theirs, once the image is published.

## Alternatives considered

| Option | Why not |
| --- | --- |
| An HTTP test mode that turns off OpenIddict's transport check | It breaks CLAUDE.md rule 2. A test setting copied into production would send passwords, codes and tokens in clear text, and nothing would stop it. |
| The image makes its own self-signed certificate at startup | Certificate code of our own, for a certificate nobody trusts: tests would still have to accept it. A given certificate uses ASP.NET Core's own settings. |
| A tenant imported whole, once, as Keycloak does | Adding a client or a user to the file does nothing for an existing tenant. Developers wipe their data to apply a change, which the first consumer's docs already warn about. |
| Converging: each start makes the server match the file | A wrong file deletes users or replaces secrets in production. Changes have a home already: the console and the admin API. |
| Seeding through the admin API from the consumer's tests | The admin API never grants admin scopes or sets passwords. Something must still create the first admin-scoped client: that's the console, or seeding. |
| The seed bound as configuration (arrays in `appsettings`, overridden by environment variables) | A secret's variable name carries array positions (`AuthServer__Seed__Tenants__0__Clients__1__Secret`). Reordering the file silently gives one client's secret to another. |
| YAML | A package (YamlDotNet, MIT) for what JSON already does. JSON matches the admin API and Keycloak's realm files. |
| Publish the image now, from `main` | No releases or versions exist yet. A `main` tag invites consumers to pin a moving target. Publishing comes with the first release. |
| `Microsoft.Extensions.Diagnostics.HealthChecks.EntityFrameworkCore` for the database check | A package (MIT) for one call to `CanConnectAsync`. |
