# ADR-0001: Tenants are rows, isolated by URL, keys, query filters and row-level security

- **Status:** Accepted (2026-12-12)
- **Date:** 2026-12-12
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) principle 3, choices M1–M3, roadmap step 2

## Context

- **Principle 3** (vision): a tenant is a row, not a deployment, with its own issuer, signing keys, branding, email texts, password policy
  and upstream identity providers. The owner decided on 2026-12-12 that a tenant is a full boundary (M1), with its own issuer at
  `https://<server>/t/<tenant>` (M2), and that operators are users of a system tenant (M3).
- **AuthServer may share a database and a process with the app that embeds it.** A missed `WHERE tenant_id = …` would hand one
  customer's users to another. For an identity provider that is the worst possible bug, so one layer isn't enough.
- **OpenIddict has no tenancy of its own.** What it does offer was checked in the source of OpenIddict 7.10.1 (tag `7.10.1`):
  - With no issuer configured, the issuer is `context.Options.Issuer ?? context.BaseUri`, and the ASP.NET Core host builds
    `BaseUri` from the request's scheme, host and **`PathBase`** (`OpenIddictServerAspNetCoreHandlers.cs`, `InferIssuerFromHost`).
    Endpoint URIs configured as relative paths are resolved against the same base. So a request whose `PathBase` is `/t/acme`
    gets the issuer `https://<server>/t/acme` (no trailing slash, as Keycloak's `/realms/<name>`), and its discovery document lists
    `/t/acme/connect/…` endpoints.
  - Every handler reads keys from the transaction's options: signing (`context.Options.SigningCredentials`), the JWKS document,
    and validation (`context.Options.TokenValidationParameters`, whose `IssuerSigningKeys` is a lazy query over that list,
    set in `OpenIddictServerConfiguration.PostConfigure`).
  - The transaction and its options come from `IOpenIddictServerFactory`, registered as scoped (`TryAddScoped`). The default
    `OpenIddictServerFactory` sets `Options = IOptionsMonitor<OpenIddictServerOptions>.CurrentValue`. Replacing the factory is enough
    to give each tenant its own options, and so its own signing keys.
  - Ephemeral keys are created once, when the builder method runs. Re-running the options' configuration reuses them, and development
    certificates are read again from the same store.
  - OpenIddict's entity caches (applications by client id, scopes by name…) are scoped (`OpenIddictCoreExtensions.cs`): each request
    has its own, so two tenants can use the same client id without seeing each other's entry. The EF Core stores also use the
    application-wide `IMemoryCache`, for JSON they parse from a column (redirect URIs, permissions…). Each key is a fixed GUID plus the
    column's text, never a row's id (`OpenIddictEntityFrameworkCoreApplicationStore.cs` and the scope and token stores), so identical text
    shares a parsed value and nothing else.
- **PostgreSQL row-level security** binds every query on a table to a policy, whatever the SQL. Superusers and roles with `BYPASSRLS`
  always bypass it. With `FORCE ROW LEVEL SECURITY` it applies to the table's owner too.

## Decision

**A tenant is a row in `auth.tenants`, reached at `/t/<slug>`. That path sets the request's tenant and its `PathBase`, so OpenIddict issues
tokens with the tenant's own issuer, signed with the tenant's own keys. Every other table carries `tenant_id`, enforced twice: by EF Core
query filters and by forced PostgreSQL row-level security.**

### Tenants

- `auth.tenants`: id (UUID v7), slug, display name, status (`Active`, `Suspended`), sign-up mode (`Closed` by default, `Open`), creation time.
  It's the one table without `tenant_id`, with the Data Protection keys and the migrations history.
- A slug is 2 to 63 characters: lowercase letters, digits and inner hyphens. It never changes: it's part of the issuer.
- **The system tenant** has the slug `system`, reserved. Its users are the operators; its administrators manage tenants.
  `InitializeAuthServerAsync()` creates it at startup, then the bootstrap administrator inside it. It can't be suspended or opened to sign-up.
- An administrator is a user with `is_administrator`. In the system tenant, an administrator is an operator.

### Resolving the tenant

- `app.UseAuthServerTenancy()`, called by the host before `UseRouting()` and `UseAuthentication()`, reads `/t/<slug>/…` (case-sensitive,
  like browsers matching the cookie path). It finds the active tenant with that slug, sets it on the scoped `ITenantContext`, and moves
  `/t/<slug>` from `Path` to `PathBase` for the rest of the request. An unknown or suspended tenant gets 404. It refuses to run after
  routing or authentication, which would have seen the full path.
- Under `/t/<slug>`, only AuthServer's paths exist (`/connect`, `/Auth`, the discovery and JWKS documents, its static files): the host
  app's routes aren't repeated in every tenant. Every other request passes through untouched, so an embedding app keeps its own
  `/auth/…` or `/connect/…` routes.
- There is no tenant-less issuer. Outside a tenant, OpenIddict gets options with no endpoint, so it recognizes no request, whatever the
  middleware order. The `/connect` endpoints (an endpoint filter) and the Auth area's pages (a page filter, and the session cookie's login
  redirect) answer 404 by themselves. The error page works without a tenant.
- The tenant only ever comes from the URL, never from a form, a header, a claim or the user's email.

### Keys

- Each tenant has its own RSA signing keys (2048 bits, RS256) in `auth.signing_keys`, created on first use. The private key is stored as
  PKCS#8, protected with ASP.NET Core Data Protection under a purpose that includes the tenant's id, so a key copied to another tenant's
  row doesn't unprotect.
- The first key is created under a lock on the tenant's row, so instances starting together agree on one key.
- A replacement `IOpenIddictServerFactory` gives each transaction the tenant's options: built once per tenant with the regular
  configuration, then holding the tenant's signing keys instead of the default ones, and cached. The JWKS of `/t/acme` lists only acme's keys.
  A key that doesn't unprotect fails the tenant's requests: there is no fallback to another key.
- Encryption credentials stay shared: they encrypt what only the server reads (codes, refresh tokens). Those tokens are also signed with the
  tenant's key and carry its issuer, and their database entries are tenant-owned, so another tenant can't redeem them.
- `Credentials:Signing` goes away. Production needs the encryption certificate and a persistent Data Protection key ring.
  The standalone host keeps that key ring in `auth.data_protection_keys`, encrypted with a certificate (`DataProtection:Certificate`).
  The certificate is required in the `Certificates` credentials mode: otherwise a copy of the database alone would yield every tenant's key.

### Data

- Every other entity implements `ITenantOwned`: users and their claims, logins and tokens; OpenIddict's applications, authorizations, scopes
  and tokens (subclasses of OpenIddict's entities); signing keys.
- **Layer 1, EF Core:** each tenant-owned entity has a query filter on the current tenant. Without a tenant, it matches nothing.
  Saving stamps the current tenant on new rows, and refuses a row of another tenant or a changed `tenant_id`.
- **Layer 2, PostgreSQL:** each tenant-owned table has row-level security, enabled and forced, with one policy, `tenant_isolation`:
  `tenant_id = NULLIF(current_setting('authserver.tenant_id', true), '')::uuid`, for reading (`USING`) and writing (`WITH CHECK`).
  An EF Core connection interceptor sets `authserver.tenant_id` each time a connection opens, empty without a tenant. Unset, the policy
  matches nothing. The setting has its own name so that an app sharing the database can use its own.
- **The database role:** AuthServer refuses to start when it connects as a superuser or a role with `BYPASSRLS`, since the policies would
  then do nothing, or when a table with `tenant_id` lacks row-level security, forced, with its policy. It may own its tables: forced
  row-level security applies to the owner.
- **What layer 2 covers:** a query that forgets the tenant, through raw SQL or a missing filter. It doesn't stop arbitrary SQL run as the
  server's own role, which can set `authserver.tenant_id` itself, or, as the owner, turn the policies off. A separate migrations role
  (follow-up) removes the second.
- **Uniqueness is per tenant:** user names and emails, client ids and scope names are unique within their tenant. The same person has
  one account per tenant.

### Sessions

- The session cookie's path is the tenant's path (the cookie handler uses `PathBase` when no path is set), so a browser doesn't send
  acme's session to another tenant.
- The session also carries the tenant's id. Validation rejects a session of another tenant before the security stamp check.

## Consequences

### Positive

- A user, a client, a code, a refresh token or a session of one tenant is unusable in another, at four levels: the URL, the keys and issuer,
  the query filters, and the database's policies.
- A relying party configured for one tenant rejects every other tenant's tokens with standard validation (issuer and keys), with no code.
- No protocol code: OpenIddict computes the issuer and signs with the keys it's given. The new code resolves tenants, stores keys and
  picks the options.
- On-premise is the same code with two tenants: `system` for the operators, one for the organization.

### Negative / costs

- **A product serving many tenants configures one OpenID Connect authority per tenant** (issuer, client id, secret), and creates its client
  in each tenant. That's the cost of M2 and M6.
- **Signing keys depend on the Data Protection key ring.** If it's lost, the tenants' keys can't be read and must be created again (by
  deleting their rows), which invalidates outstanding access and ID tokens. Persisting the key ring, and protecting it with a certificate,
  becomes a production requirement.
- **Two database settings to get right:** a role that isn't a superuser and has no `BYPASSRLS`, and session pooling (a transaction-mode
  pooler could hand one transaction's `authserver.tenant_id` to another). The first is checked at startup; the second only documented.
- **Each request to a tenant reads `auth.tenants`.** A short cache can come later.
- **The tenant's options are cached for the process's life.** Key rotation will have to evict them.
- **One slug, forever.** Renaming a tenant's URL would change its issuer and break every relying party.
- The Initial migration is rebuilt: a database created before this change must be recreated (no production data exists).

### Follow-ups

- [ ] Admin API (step 3): create a tenant with its first administrator, who gets an invitation.
- [ ] Key rotation: a new key, the old one published until its tokens expire, then removed; evicting the cached options.
- [ ] A host name per tenant, as an option to the path (M2).
- [ ] Upstream logins (step 6): Identity's `user_logins` key is (provider, provider key) for the whole server. Make it per tenant before the first external login.
- [ ] Optionally, a separate migrations role that owns the tables, and a server role with only `SELECT, INSERT, UPDATE, DELETE`.
- [ ] Foreign keys between tenant tables that include `tenant_id` (`(tenant_id, user_id)` → `(tenant_id, id)`): PostgreSQL checks foreign
  keys without row-level security, so today only the application keeps a child row in its parent's tenant.
- [ ] Step 3: changing a user's administrator flag updates their security stamp; the admin API checks the operator role itself
  (`TenantService` doesn't); creating the system tenant and bootstrap administrator tolerates several instances starting at once.

## Alternatives considered

| Option | Why not |
| --- | --- |
| One issuer for every tenant, with a tenant claim | Rejected by the owner (M2). Every relying party would have to check the claim, and the server would find the tenant from the client id or a parameter |
| A host name per tenant only (`acme.auth.example.com`) | Needs wildcard DNS and certificates for every install, which on-premise customers don't have. Kept as a later option: OpenIddict infers the issuer from the host just as well |
| A schema or a database per tenant | Migrations multiply with tenants, and connection pools per tenant. Row-level security gives the same isolation in one schema |
| Query filters only, no row-level security | One layer: raw SQL, a forgotten filter or a future `IgnoreQueryFilters` would leak across tenants with nothing to stop it |
| One set of signing keys for every tenant | Simpler, and the issuer already separates tenants. But it breaks principle 3: a key compromise or a rotation concerns every tenant at once |
| Signing keys stored in clear in the database (as Keycloak does) | A database dump would let anyone sign tokens for every tenant |
| Signing keys wrapped with the encryption certificate (`EnvelopedCms`) | No dependency on the Data Protection key ring, but key wrapping code of our own and another package (`System.Security.Cryptography.Pkcs`). Data Protection does the same job and is part of ASP.NET Core |
| Copying `OpenIddictServerOptions` by reflection for each tenant | Brittle across OpenIddict versions. Running the regular configuration again uses only public APIs |
