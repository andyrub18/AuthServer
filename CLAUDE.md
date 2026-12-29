# AuthServer

An identity provider for business software on .NET 10: OpenID Connect from OpenIddict 7, accounts from ASP.NET Core Identity,
PostgreSQL through EF Core. Products send their users here to sign in and get standard tokens. It runs as its own server or as a
library inside an app. Meant to be reused by several products, so **nothing in it belongs to one product**. "AuthServer" is a placeholder name.

**Status:** roadmap step 2 (tenancy, ADR-0001) is done. Step 3 is under way: server-side sessions and stored action tokens
(ADR-0002, ADR-0003) are built, and so are service clients, the admin API's users endpoints and invitations (ADR-0004), token
revocation and introspection with API clients (ADR-0005), audit events (ADR-0006), and the rest of the admin API: user search,
changes and erasure, clients, API scopes and tenants (ADR-0007), with the console's matching pages, the contract suite (ADR-0008),
a container image with health endpoints and startup seeding, which CI checks with the contract suite (ADR-0009, amended by
ADR-0010), safeguards against an administrator taking over another's account (ADR-0011, amended by ADR-0012), and users'
own account pages: forgot password, a new confirmation link, changing one's password and email address (ADR-0014).
Step 3's exit test is left: the first consumer's port contract run against AuthServer. Step 4 is built: user pages and emails
in English, French and Haitian Creole, each tenant's languages, look and email templates (ADR-0016), with a user's names only
in an administrator's password link, to a confirmed address (ADR-0017, ADR-0018); the French and Creole texts await a native
speaker's review before a release. Registration asks for no password: its emailed link confirms the address and sets the
password (ADR-0019), and seeding refuses a password without a verified address (ADR-0020). Step 5 is built: authenticator
apps with recovery codes, sign-in's second step and a tenant's requirement (ADR-0021), passwords or codes sent
at once each counting toward lockout (ADR-0022), rate limits per IP address, typed email address and service client, with
one answer for every refused sign-in (ADR-0023), the password policy: a length per tenant, a built-in list of common
passwords, and a password blocked after 100 wrong ones in a row (ADR-0024, amended by ADR-0025), passkeys, as a
whole sign-in or after a password (ADR-0026, amended by ADR-0027), a second factor required of one user (ADR-0028), audit
events kept for a year by default (ADR-0006), and each tenant's session and token lifetimes, with a maximum from the sign-in for
both (ADR-0029). Step 6 is built: sign-in through a tenant's own OpenID Connect provider, Entra ID, Google or any other, chosen by
email domain (ADR-0030, amended by ADR-0031); its exit test, by hand with a real Entra directory and a real Google Workspace, is left.
Step 7 is built for users: a tenant's directory creates, changes and disables them with SCIM 2.0 (ADR-0032, amended by ADR-0033); its exit test, by hand with a
real Entra directory, is left. Step 8 is built: sign-in through a tenant's own SAML 2.0 provider (ADR-0034), tried by hand with a real Keycloak; a real Entra
directory is left. Step 9 is built: sign-in with an account of a tenant's LDAP directory or Active Directory (ADR-0035, amended by ADR-0036), tested with a real
OpenLDAP; its exit test, by hand with a real Active Directory, is left. Step 10 is built: themes, looks that operators define in the configuration
and pick for each tenant, on its pages and in its emails (ADR-0037). See `docs/vision.md`, section 8.

## Read before working

- `docs/vision.md`: what AuthServer offers, its glossary, the domain model and the roadmap. It's a **draft**: sections marked
  *Proposed* aren't decided. Don't build a Proposed item without asking.
- `docs/adr/`: **accepted ADRs are binding.** If a task seems to need a deviation, stop and propose a new ADR (`/adr`) instead of coding around it.
- `README.md`: running, connecting an app, configuration, embedding. Keep it true when the code changes.

## Layout

```text
AuthServer.slnx                    the solution. Directory.Build.props (net10.0, nullable, warnings as errors), Directory.Packages.props (versions)
src/AuthServer.Core                tenants, users, sessions, action tokens, clients, API scopes, signing keys, connections to identity providers
                                   (Connections/), users that a directory provisions (Directories/), email (templates, renderer, texts in
                                   Resources/), languages, branding, themes (Theming/). No ASP.NET Core, no EF Core
src/AuthServer.EntityFrameworkCore AuthServerDbContext (schema `auth`, tenant filters, row-level security), Migrations/
src/AuthServer.AspNetCore          OpenIddict server, tenant resolution (/t/{slug}) and per-tenant keys, session cookie, endpoints (/connect),
                                   sign-in through tenants' own providers (Upstream/),
                                   SCIM for tenants' directories (/scim/v2, Scim/), admin API (/api/admin/v1), rate limits (RateLimiting/),
                                   Razor pages (Area "Auth", /Auth) and their texts (Resources/), the page language (Localization/),
                                   AddAuthServer/UseAuthServerTenancy/MapAuthServer
src/AuthServer.Host                the standalone server: Program.cs and configuration only
tests/AuthServer.Tests             unit tests
tests/AuthServer.IntegrationTests  the real Host on a PostgreSQL container (Testcontainers)
tests/AuthServer.ContractTests     the contract suite (ADR-0008): HTTP only, against the Host in-process or a server given by environment variables
tests/AuthServer.EmbeddedLayout    an embedding app's own layout, compiled for the integration tests (ADR-0037). No tests in it
docs/                              vision.md, adr/
tools/                             scripts run by hand: build-common-passwords.cs builds Core's list of common passwords (ADR-0024, ADR-0025)
compose.yaml                       PostgreSQL for local runs; deploy/postgres/init creates the server's role (not a superuser)
Dockerfile                         the standalone server's image (ADR-0009); deploy/seed/ holds the contract suite's seed file
THIRD-PARTY-NOTICES.txt            the licenses of the packages that ship, in the image too (ADR-0034): a new package gets a line
.github/workflows/ci.yml           deprecated packages, build, format check, migrations check and tests; then the image, seeded, checked by the contract suite
```

## Commands

- Once per clone: `dotnet tool restore` (pinned `dotnet-ef`).
- Local database: `docker compose up -d`. The Host's bootstrap password: `dotnet user-secrets set "AuthServer:Bootstrap:Password" "<pwd>" --project src/AuthServer.Host`.
- Run: `dotnet run --project src/AuthServer.Host` (https://localhost:7028; migrates and creates `admin@localhost` in Development).
- Image: `docker build --tag authserver .` (README, "Run it in a container"; a seed file: "Seeding").
- `dotnet build` from the repository root (warnings are errors).
- `dotnet test` runs the three test projects on Microsoft Testing Platform. The integration tests and the contract suite need Docker.
  One project: `dotnet test --project tests/AuthServer.Tests`.
- `dotnet format --verify-no-changes` (the format hook only fixes whitespace; this also checks style and naming).
- New migration: `dotnet ef migrations add <Name> --project src/AuthServer.EntityFrameworkCore --output-dir Migrations`.
  Its SQL: `dotnet ef migrations script --project src/AuthServer.EntityFrameworkCore`.

## Non-negotiables

1. **Generic.** No product's names or concepts (SGC or any other) in code, configuration or the README. A product's need becomes a
   generic feature, or stays in the product. Products are named only in the vision's "First consumers".
2. **No protocol or crypto code of our own.** OpenIddict issues and validates tokens, Identity hashes passwords. Never turn off an
   OpenIddict check or PKCE. Every claim goes through `ClaimDestinations`, with the narrowest destination. One exception (ADR-0035): the small
   LDAP client, `LdapConnection`, on .NET's own TLS and ASN.1 reader. It binds, searches and unbinds; anything more needs an ADR.
3. **Identity only.** No roles, permissions or groups for apps to authorize with. AuthServer's own administrator flag is for its console:
   never in a token or a userinfo answer, and the admin API neither sets nor returns it (it only refuses to change administrators, ADR-0004).
4. **Embeddable.** Named schemes and policies only, never the host app's defaults: no `AddIdentity`, no default scheme, no app-wide
   middleware, filters, Data Protection, CORS, cookie policy or JSON options. URLs under `/t/{slug}` (pages `/Auth`, endpoints `/connect`,
   admin API `/api/admin`, SCIM `/scim`), tables in `auth`.
5. **Tenant-scoped** (ADR-0001). Every table but `tenants` and `data_protection_keys` implements `ITenantOwned`, gets the query filter, and
   gets `EnableTenantRls` in its migration. The tenant comes only from the URL (`/t/{slug}`), never from a form, a claim or a client id.
   Uniqueness is per tenant. The server's database role is never a superuser or `BYPASSRLS`.
6. **Account security.** The same answer for every sign-in failure and for "forgot password". Local redirects only. Antiforgery on every POST.
   A password or email change updates the security stamp, which ends sessions and refuses refresh tokens.
7. **Nothing secret or personal in logs.** No password, token, code, client secret, cookie, security stamp or email address in logs,
   exceptions, error responses or URLs. Log ids.
8. **Few dependencies.** A package must earn its place (what does it save over a short helper?), with its license checked. Versions only in
   `Directory.Packages.props`. No Duende packages.
9. **Secrets:** never read, print or commit user-secrets, `.env*`, `appsettings.*.local.json`, certificates or keys (`.pfx`, `.pem`, `.key`).

## How to work

- **Plan first** for anything beyond a couple of files: the files to touch, the tests, the migration, the ADRs involved. Keep changes to the task.
- **Tests are part of the task:** unit tests for rules; integration tests through real flows (`TestBrowser` for pages, `Oidc` for the protocol)
  for anything touching persistence, sign-in, tokens or authorization. Each security behavior gets a regression test.
- **Before saying "done":** `dotnet build`, `dotnet test` and `dotnet format --verify-no-changes` pass; README and `docs/vision.md` updated.
  Report what you ran and the results honestly, including failures.
- **Git:** short-lived branches from `main` (`feat/…`, `fix/…`, `docs/…`), Conventional Commits (`feat(admin-api): …`).
  Don't commit or push unless asked.
- **When unsure** about behavior, check the vision, the ADRs, then how Keycloak or the OpenID specs handle it, then ask. Don't invent rules.

## Agent tooling in this repo

- **Path-scoped rules** in `.claude/rules/`: `src.md` (`src/**`), `tests.md` (`tests/**`), `docs.md` (`docs/**`, `README.md`).
- **Format hook** (`.claude/settings.json`, `.claude/hooks/format-edited-file.mjs`): after each Edit or Write of a `.cs` file under `src/` or `tests/`,
  `dotnet format whitespace` formats it with `.editorconfig`.
- **Skills:** `/adr` drafts an ADR; `/add-feature` implements one roadmap item end to end.
- **Subagent:** `security-reviewer` reviews a diff for an identity provider's risks and these principles. Run it before a pull request
  that touches sign-in, tokens, accounts, the admin surface or persistence.
