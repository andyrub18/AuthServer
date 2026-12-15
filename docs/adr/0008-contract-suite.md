# ADR-0008: The contract suite: black-box tests of the admin API and the protocol, run against any server

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) section 7 and roadmap step 3; the follow-ups of [ADR-0004](0004-admin-api-and-service-clients.md),
  [ADR-0005](0005-token-revocation-and-introspection.md), [ADR-0006](0006-audit-events.md) and
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md)

## Context

- **What consumers rely on.** A product reaches AuthServer through two boundaries only: standard OpenID Connect, and the admin API v1
  (vision, sections 2 and 7). ADR-0004 fixed the API's contract: JSON with its own options, problems with stable codes, the version in
  the path, and "within v1, changes only add". Several products will each write an adapter against that contract, as the first one
  already has for Keycloak.
- **What the vision asks:** "A contract test suite for this API ships with AuthServer, so a consumer's adapter can run it against a real
  server" (section 7). Step 3's exit test is a consumer's own port contract passing against AuthServer. ADR-0004 to ADR-0007 each left
  a follow-up for the suite: the endpoints, revocation and introspection from a consumer's side, and the audit events of its own calls.
- **What exists:**
  - `tests/AuthServer.IntegrationTests` drives the real Host on a PostgreSQL container. It reaches into the server too: it creates data
    through Core services, reads the database, and captures emails and logs. So it can only run in-process, and it can't tell a consumer
    whether *their* server keeps the contract.
  - Nothing runs against a deployed server, and nothing checks that a later version still answers what an earlier adapter expects.
- **How the first consumer works:** its adapter's tests start the identity provider from a container image and import a realm file with
  a known service account. AuthServer has no image and no startup seeding yet; the owner chose to decide those in their own ADR, next.
- **The owner chose on 2026-12-15:** a black-box test project, HTTP only in its tests, that runs in-process in CI and against any server
  given by environment variables, from a checkout of the version a consumer deploys.

## Decision

**A new test project, `tests/AuthServer.ContractTests`, checks the admin API v1 and the protocol as a consumer sees them, over HTTP only.
It runs in CI against the real Host in-process, and against any server whose address, tenant and service client are given by
environment variables.**

### Two ways to run

| | In-process (default) | Remote |
| --- | --- | --- |
| When | No `AUTHSERVER_CONTRACT_URL` | `AUTHSERVER_CONTRACT_URL` is set |
| Server | The real Host, on a PostgreSQL container (Testcontainers), as the integration tests do | The server at that address |
| Tenant and clients | Created by the fixture at startup | Given: `AUTHSERVER_CONTRACT_TENANT`, `AUTHSERVER_CONTRACT_CLIENT_ID`, `AUTHSERVER_CONTRACT_CLIENT_SECRET` |
| Tenants' endpoints | Run, with an operators' client the fixture creates | Run only when `AUTHSERVER_CONTRACT_OPERATOR_CLIENT_ID` and `…_SECRET` are given; skipped otherwise |
| Runs | In `dotnet test`, so in CI on every pull request | `dotnet test --project tests/AuthServer.ContractTests` |

- **The tests use HTTP only.** They see the server through a `ContractServer` fixture: an `HttpClient`, the tenant's base address and the
  credentials. Only the fixture's in-process part references AuthServer's projects, to start the Host and create the tenant and clients.
  A test never reads the database, a service, an email or a log.
- **The client the suite is given** is a service client of the tenant with `admin.users.manage`, `admin.audit.read` and
  `admin.clients.manage`. With `admin.clients.manage` the suite creates the other clients and API scopes it needs. It asks for narrower
  tokens to check refusals.
- **Remote mode refuses to start** without the tenant and the client, with a tenant value that isn't a slug, and in the operators' tenant
  (`system`). The README tells consumers to give it a tenant of its own. It takes `https`, or `http` for a server on the same machine, and
  follows no redirects: its requests carry its secrets.
- **Its output holds no secret.** An error about a variable names the variable, never its value. A failure message that shows a body
  hides its tokens and client secrets, since a remote run's output can end up in a consumer's CI logs.

### What it checks

| Area | Checks |
| --- | --- |
| Discovery | The tenant's document: issuer, the endpoints a consumer uses, grant types, PKCE with `S256`; signing keys in its JWKS |
| Client credentials | A token for an admin scope validates through the discovery document and JWKS (issuer, audience `authserver-admin`, signature), with `sub` the client id; a wrong secret is `invalid_client`; an unknown scope is `invalid_scope` |
| Revocation and introspection | With an API scope, an API client and a service client the suite creates: the token's audience is the API; the API client introspects it as active; once the service client revokes it, it's inactive |
| Users | Every endpoint: create (with and without a given id), read, look up, search and page, merge patch, disable, enable, sessions, end sessions, links, erase; and the refusals: `user.email_taken` with `userId`, `user.id_taken` after erasure, `user.not_found`, `validation_failed` |
| Clients and API scopes | Create, read, list, patch, replace a secret (the old one is then refused), delete; admin scopes refused; `api_scope.in_use` with `clientIds` |
| Tenants | With an operators' client: create with a first administrator, read, list, patch, `tenant.slug_taken`; a suspended tenant's discovery answers 404 |
| Audit events | The events of the suite's own calls, with its client as actor (`client`, its client id), found by `userId` and `action`, a page at a time |
| Every answer | `unauthorized` without a token and `insufficient_scope` without the scope, with `WWW-Authenticate: Bearer`; problems as `application/problem+json` whose `status` matches; `Cache-Control: no-store`; unknown members refused |

- **It checks what consumers read, and tolerates additions.** It reads the members it needs, with their types, and ignores the others.
  It never compares a whole body or a list of members. So a v1 addition never fails an earlier version of the suite.
- **An earlier suite against a later server** is how "changes only add" is checked: a consumer runs the suite of the version their
  adapter was built against on the version they're moving to.
- **Left out:** pages and browser flows, the content of emails, timing (lifetimes, lockout), and anything only the console does. The
  integration tests cover those. A link sent is checked through its `user.link_issued` event.

### Its data

- **Each test makes its own:** users at unique `example.test` addresses, clients and scopes with unique ids. Tests run in parallel.
- **It cleans up what it can:** it erases the users and deletes the clients and API scopes it made, including what a server made while
  answering wrongly, and suspends the tenants it made. A removal that fails is a warning, never the reason a test fails. Erased users keep
  their row (ADR-0007), and tenants aren't deleted, so a remote tenant accumulates erased rows, and tenants when the operators' client
  is given.
- **Emails go to `example.test`,** a domain that never receives mail (RFC 2606). A remote server's SMTP settings point at a mail sink,
  such as Mailpit. Development without SMTP settings writes emails, links included, to the log: only for a server on the same machine
  as the suite. Elsewhere, a server without SMTP settings refuses to send, and the suite's links and tenants fail.

### What its first run changed in the server

The suite's first run found two faults, fixed in the same change, each with an integration test:

- **Conflicts between transactions are tried again.** OpenIddict deletes a client or an authorization with its tokens in a serializable
  transaction, and PostgreSQL refuses one of two that overlap (40001). The suite deletes what it made in parallel, and some deletes
  answered 500. AuthServer's DbContext now uses `ConflictRetryStrategy`: it tries an operation again on a serialization failure (40001)
  or a deadlock (40P01) only, up to 6 times, after a random wait below a ceiling that doubles from 40 ms to 1 s (2.24 s at most in all).
  Both errors mean nothing was committed, so a replay never repeats work. A timeout or a lost connection still fails at once: its
  transaction may have committed, and trying again would load a struggling database. A retrying strategy refuses a transaction begun
  outside it, so AuthServer's own transactions run inside `Database.CreateExecutionStrategy().ExecuteAsync`, as OpenIddict's do.
- **The admin API's 401 and 403 answers carry `Cache-Control: no-store`,** as ADR-0007 requires of every answer. The authentication
  handler writes them, so the endpoints' filter never ran for them.

## Consequences

### Positive

- **The contract is executable.** A change that breaks what a consumer reads fails CI on the pull request that makes it.
- **A consumer can check their own deployment** before they point an adapter at it, and check an upgrade before they take it.
- **ADR-0004 to ADR-0007's follow-ups for the suite are done,** without exposing anything new on the server.
- **The integration tests stay free** to use internals; the suite stays free of them.

### Negative / costs

- **Some checks exist twice,** in the integration tests (with internals) and in the suite (over HTTP). The suite keeps to what a consumer
  sees, so the overlap stays small.
- **CI starts a second PostgreSQL container** and a second Host for the suite: seconds, not minutes.
- **Remote runs leave data behind:** erased rows, and suspended tenants when the operators' client is given.
- **Consumers need a checkout** of AuthServer at the version they test, and the .NET SDK. A package can come later from the same code.
- **The suite can't check what it can't see:** that an email was delivered, or that a page works.
- **An app that embeds AuthServer can't call its services inside a transaction of its own** on `AuthServerDbContext`, or inside a
  `TransactionScope`: EF Core refuses a retrying strategy's operations there. The README says so.

### Follow-ups

- [ ] A container image and startup seeding (tenants, service clients with given secrets, users with fixed ids), so a consumer's adapter
      tests start AuthServer as they start Keycloak. Their own ADR, next.
- [ ] CI runs the suite of the latest release against the current code once releases exist, to check that changes only add.
- [ ] A package of the suite, if consumers ask for one.
- [ ] The suite covers `/tenant` and email templates when step 4 adds them.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Tag a subset of the integration tests as the contract | They create data and read results through internals, so they can't run against another server. A consumer couldn't check their deployment or an upgrade. |
| Publish the suite as a NuGet package now | Versioning and publishing for a suite with no outside user yet. The same tests can become a package later. |
| Consumer-driven contracts (Pact) with a broker | Each consumer writes and publishes its expectations, and AuthServer verifies them against a broker: an infrastructure service and a library (Pact .NET, MIT) for what one shared suite covers. Worth revisiting if consumers' expectations diverge. |
| An OpenAPI document with schema checks | It describes shapes, not behavior: a revoked token being inactive, the events of a call, a rotated secret refused. It can come later as documentation beside the suite. |
| A Postman or Bruno collection | Another toolchain beside .NET, assertions in JavaScript, and no in-process run in CI. |
| For the conflicts: EF Core's own retry (`EnableRetryOnFailure()`) | It also retries timeouts and lost connections: a slow query runs up to seven times with waits up to 30 s, and a transaction whose commit was answered by a lost connection runs twice. |
| For the conflicts: catch them in `ClientService` | Core has no EF Core, and every OpenIddict delete and prune has the same transaction: the fix belongs where the DbContext is configured. |
| For the conflicts: delete one at a time in the suite | It hides a 500 that consumers deleting in parallel would meet. |
