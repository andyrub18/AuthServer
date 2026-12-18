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
| [0007](0007-admin-api-users-clients-scopes-tenants.md) | The rest of the admin API v1: search, change and erase users (an anonymized row keeps the id); clients and API scopes under `admin.clients.manage`, never with admin scopes; secret rotation; tenants for the operators' service clients (`admin.tenants.manage`); the tenant's settings and templates wait for step 4 | Accepted, amended by ADR-0011 |
| [0008](0008-contract-suite.md) | The contract suite: a black-box test project that checks the admin API v1 and the protocol over HTTP, in-process in CI and against any server given by environment variables; it reads what consumers read and tolerates additions | Accepted |
| [0009](0009-container-image-and-seeding.md) | A container image and startup seeding: the standalone server as a non-root chiseled image serving HTTPS with a given certificate (no HTTP mode); a JSON seed file, read by any server at startup, creates the tenants, API scopes, clients and users it lists when they're missing and never changes or deletes what exists; secrets and passwords by `${VARIABLE}`; health endpoints; CI runs the contract suite against the seeded image | Accepted, amended by ADR-0010 |
| [0010](0010-seeding-and-tenants-changes.md) | Seeding and tenants' own changes (amends 0009): an existing item is never checked against the database again; a seeded user erased since stays erased, with a warning, instead of stopping startup; deleted items listed in the file still come back; the readiness check reads the operators' tenant through the tenant store | Accepted |
| [0011](0011-administrator-takeover-safeguards.md) | Safeguards against taking over another administrator's account (amends 0007): a verified old address is told when someone else changes a user's email; an administrator types their password again for each console action that changes another administrator's address, sends them a link, disables or erases them; refusals recorded | Accepted, amended by ADR-0012 |
| [0012](0012-password-to-invite-an-administrator.md) | Typing one's password to invite an administrator (amends 0011): the console asks for the acting administrator's password before inviting a user as an administrator, as for ADR-0011's actions; any console action that can make an administrator asks too | Accepted |
| [0013](0013-when-a-link-email-cannot-be-sent.md) | When an emailed link can't be sent: logged by user id, purpose and exception type, never the mail server's answer; the console says so (an invitation's user stays, to be invited again from their page); the admin API answers 503 `email.not_sent`; registration and tenant creation fail as before for now | Accepted, amended by ADR-0014 and ADR-0015 |
| [0014](0014-self-service-account-pages.md) | Self-service account pages (amends 0013): "forgot password" with one answer and its email sent in the background; the sign-in page sends a new confirmation link once the password is right, after counting unconfirmed accounts' wrong passwords; changing one's own password (this browser stays signed in, other sessions end) and email (the new address verified first, the old one told), each asking for the current password; one self-requested link per purpose per interval until step 5 | Accepted, amended by ADR-0015 |
| [0015](0015-unsent-link-email-as-a-result.md) | A link email that can't be sent is a result (amends 0013, and 0014 where it names the exception): `ActionEmail`'s send methods return an `AdminResult` with the code `email.not_sent` instead of throwing `EmailNotSentException`, which is deleted; every answer, log and code stays as it is; tenant creation keeps its 500 until its answer is decided | Accepted |
| [0016](0016-localization-branding-and-email-templates.md) | Localization, branding and tenants' email templates: user pages and emails in English, French and Haitian Creole from AuthServer's own resources (never ASP.NET Core's app-wide localization), each tenant enabling its languages; a page's language from the person's pick, `ui_locales`, the user, `Accept-Language`, then the tenant's default, an email's from its recipient; an uploaded logo, an accent color and a sender name per tenant; tenants' own templates as plain text with fixed placeholders, rendered by AuthServer into its own HTML; `/tenant` and its templates under `admin.tenant.manage` | Accepted |
