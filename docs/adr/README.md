# Architecture Decision Records

An ADR records one significant decision: its context, the choice, and its consequences.
They're short, numbered and **immutable once accepted**. To change a decision, write a new
ADR that supersedes the old one, and set the old one's status to `Superseded by ADR-XXXX`.

- Template: [0000-template.md](0000-template.md)
- Create a new one with the `/adr` skill, or copy the template by hand.
- Statuses: `Proposed` → `Accepted` → (`Deprecated` | `Superseded by ADR-XXXX`). `Rejected` is also valid.
  When a later ADR changes only one detail, the old one becomes `Accepted, amended by ADR-XXXX`.

The decisions taken before this folder existed (OpenIddict, ASP.NET Core Identity without its defaults, PostgreSQL with EF Core,
embeddable library, identity only, signed JWT access tokens) are the principles in [CLAUDE.md](../../CLAUDE.md) and
[the vision](../vision.md#2-principles).

## Index

| # | Decision | Status |
| --- | --- | --- |
| [0001](0001-tenancy-model.md) | Tenancy: tenants as rows at `/t/<slug>`, an issuer and signing key per tenant, query filters and row-level security | Accepted |
| [0002](0002-server-side-sessions.md) | Server-side sessions: a row per session named by `sid`, checked on every request, ended by sign-out, by the user everywhere, or by an administrator | Accepted |
| [0003](0003-stored-action-tokens.md) | Stored action tokens: emailed links carry a random secret whose hash is stored; single use, a lifetime per purpose, used by POST only | Accepted |
| [0004](0004-admin-api-and-service-clients.md) | The admin API: service clients with client credentials, admin scopes and audience, tokens validated by OpenIddict with the tenant's options; problem details with stable codes; invitations and resets; links from a required public origin | Accepted |
| [0005](0005-token-revocation-and-introspection.md) | Token revocation and introspection: OpenIddict's endpoints in each tenant; clients revoke their own tokens, a refresh token's grant (one sign-in) with it; a new API client type introspects the tokens issued for it; ending a user's sessions revokes their grants and tokens; OpenIddict's logs redacted at every level | Accepted |
| [0006](0006-audit-events.md) | Audit events: an append-only, tenant-owned table written by Core at each security or administration action (sign-ins and failures, sessions, links, sign-ins to apps, revocations, admin changes); ids and IP addresses only, nothing typed; read through the admin API (`admin.audit.read`) and the console; one year of retention from step 5 | Accepted |
| [0007](0007-admin-api-users-clients-scopes-tenants.md) | The rest of the admin API v1: search, change and erase users (an anonymized row keeps the id); clients and API scopes under `admin.clients.manage`, never with admin scopes; secret rotation; tenants for the operators' service clients (`admin.tenants.manage`); the tenant's settings and templates wait for step 4 | Accepted |
| [0008](0008-contract-suite.md) | The contract suite: a black-box test project that checks the admin API v1 and the protocol over HTTP, in-process in CI and against any server given by environment variables; it reads what consumers read and tolerates additions | Accepted |
