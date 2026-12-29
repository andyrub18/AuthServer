# AuthServer: vision and offering

- **Status:** Draft, under discussion with the project owner. Sections marked **Proposed** aren't decided; section 9 lists what is.
- **Last reviewed:** 2026-12-29
- **Name:** "AuthServer" is a placeholder.

## 1. What it is

An identity provider for business software, written in .NET. Products send their users to it to sign in, and get back
standard OpenID Connect tokens. Each product's customers are tenants, with their own users, sign-in rules, branding and,
later, their own corporate sign-in (Entra ID, Google Workspace, SAML, LDAP).

It aims at what teams use Keycloak for, with less to run: one .NET process and one PostgreSQL schema, or a library mounted
inside the product itself. Protocols come from [OpenIddict](https://documentation.openiddict.com/), accounts from
ASP.NET Core Identity.

## 2. Principles

These are decided. `CLAUDE.md` turns them into rules for the code.

1. **A standard boundary.** Apps talk to AuthServer through OpenID Connect and an admin API, nothing else. Neither knows
   anything about a particular product. A product's need becomes a generic feature, or stays in the product.
2. **One library, two hosts.** The same code runs as a standalone server or inside an app's process, and never takes over that app's
   authentication defaults.
3. **Multi-tenant from the start.** A tenant is a row, not a deployment, with its own issuer, signing keys, branding, email texts,
   password policy and upstream identity providers. On-premise is the same code with one tenant.
4. **Identity only.** AuthServer says who the user is. What they may do (roles, permissions) belongs to each app.
5. **No protocol or crypto code of our own.** OpenIddict issues and validates tokens. Identity hashes passwords. A library handles SAML.
   One exception, decided in [ADR-0035](adr/0035-sign-in-with-a-directory-account.md): a small LDAP client that signs in, searches and
   signs out, because each library lets a customer's directory stop the server for every tenant. TLS and the format's reader are .NET's.
6. **On-premise isn't second class.** PostgreSQL and an SMTP relay are all it needs. No cloud service is required.
7. **Accepted by standards.** The OpenID Foundation's conformance suite and each first consumer's contract tests decide whether
   a feature works. An outside security review comes before the first production use.

## 3. Who it serves

| Person | What they do |
| --- | --- |
| App developer | Registers a client, sends users to sign in, validates tokens through JWKS, calls the admin API from the app's backend |
| Operator | Runs the server: creates and suspends tenants, sets the SMTP relay, keys and backups |
| Tenant administrator | A customer's IT, in AuthServer's own console: manages users, clients, the corporate sign-in connection, branding, email templates and sign-in rules for one tenant |
| End user | Accepts an invitation, signs in, recovers the account, sets up MFA, sees their sessions |
| Service | A machine client: gets tokens with client credentials, for an API or for the admin API |

## 4. First consumers

AuthServer is built for several products. Their needs are requirements, met in a generic way.

**SGC** (document control for regulated organizations; SaaS and on-premise). Its accepted decisions use Keycloak today.
What it needs from an identity provider, and the generic feature that meets each need:

| SGC needs | AuthServer feature | Step |
| --- | --- | --- |
| Code flow with PKCE for a confidential server-side client (a BFF) | Done | 1 |
| Sign-out with an `id_token_hint` that may have expired, without asking the user to confirm | End-session endpoint, with an acceptance test for the expired hint | 2 |
| A user's `sub` known when the user is created, never the email | The user's id is `sub`, returned by the create call | 3 |
| Invitation-only access: no self-registration | A per-tenant sign-up setting, off by default | 2 |
| An admin port: create a user or find them by email, send the set-up email, enable or disable, end their sessions | Admin API v1 | 3 |
| One set-up email that verifies the address and sets the password, valid for days, single use, refused once the user is disabled | Invitations, from stored action tokens | 3 |
| A service account that can manage users and nothing else | Service clients with admin API scopes, one tenant each | 3 |
| Fixed user ids for development data | Create a user with a given id, through the admin API or a seed file ([ADR-0009](adr/0009-container-image-and-seeding.md)) | Done |
| The invitation and the pages in French, Haitian Creole and English, in the user's language | Localization of pages and emails, with those three shipped | 4 |
| **SaaS:** each tenant's invitation and sign-in pages in its own branding (Keycloak's shared realm can't do this) | Per-tenant branding | 4 |
| MFA, brute-force protection, password policy | MFA step (authenticator apps and a tenant's requirement done, [ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md); passkeys done, [ADR-0026](adr/0026-passkeys.md); a requirement for one user done, [ADR-0028](adr/0028-requiring-a-second-factor-for-one-user.md)), lockout and rate limits (done, [ADR-0023](adr/0023-rate-limits-and-one-answer-for-refused-sign-ins.md)), password policy with a length per tenant (done, [ADR-0024](adr/0024-password-policy.md)) | 5 |
| Per-customer SSO (Entra ID, Google Workspace), then SAML and LDAP/AD | Upstream identity providers per tenant (OpenID Connect built, [ADR-0030](adr/0030-upstream-openid-connect-per-tenant.md); SAML built, [ADR-0034](adr/0034-sign-in-through-a-saml-identity-provider.md); LDAP and Active Directory built, [ADR-0035](adr/0035-sign-in-with-a-directory-account.md)) | 6–9 |
| SCIM provisioning, and directory groups the app maps to its own roles | SCIM: users built ([ADR-0032](adr/0032-provisioning-users-with-scim.md)); groups, as identity data, are a follow-up (M7) | 7 |
| Machine access for its public API | Client credentials, per tenant | 3 |

## 5. Domain model (Proposed)

### Glossary

| Term | Meaning |
| --- | --- |
| **Tenant** | A customer organization of a product, and the boundary for everything below it. Users, clients and settings belong to exactly one tenant |
| **System tenant** | The reserved tenant whose users are the operators, and whose service clients may manage tenants (Keycloak's `master` realm, as a row) |
| **User** | A person in one tenant. Their id is the `sub` of their tokens. The same email in two tenants is two users |
| **Credential** | Something a user proves: a password, a TOTP app, a passkey, recovery codes |
| **External login** | A link from a user to an account at an upstream identity provider (the connection, and the provider's id for the person) |
| **Directory link** | What a tenant's directory says of a user it provisions with SCIM: its name and id for them, the service client that manages them, and whether it disabled them |
| **Session** | A user's signed-in state on one browser, kept on the server so it can be listed and ended |
| **Action token** | A single-use link sent by email: an invitation, an email check, a password reset |
| **Client** | An app registered in a tenant: web (confidential), SPA or native (public), service (machine), or API (a resource server that introspects the tokens sent to it) |
| **API scope** | Access to an API, requested by clients, carried in access tokens with the API as audience |
| **Identity provider connection** | A tenant's link to an upstream identity provider: OpenID Connect, SAML or LDAP. `Connection` in the code, "sign-in provider" on the console's pages |
| **Audit event** | A record of a security or administration action, in its tenant |
| **Email template** | A tenant's own subject and body for one of AuthServer's emails, in one language. Every email goes through the server's one SMTP relay |

### Entities

| Entity | Holds | Stored in | Step |
| --- | --- | --- | --- |
| Tenant | slug, display name, status (active, suspended), languages (default, enabled), branding (accent color, email sender name; the logo in `tenant_logos`, tenant-owned), theme (a name in the server's configuration, set by operators), sign-in settings (sign-up mode, password policy, MFA policy, session and token lifetimes) | own table, global | 2; languages and branding in 4 ([ADR-0016](adr/0016-localization-branding-and-email-templates.md)); the MFA policy (`mfa`) in 5 ([ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md)), the password policy (`password_min_length`) in 5 ([ADR-0024](adr/0024-password-policy.md)), the five lifetimes in 5 ([ADR-0029](adr/0029-session-and-token-lifetimes-per-tenant.md)), and the theme in 10 ([ADR-0037](adr/0037-themes.md)) |
| Signing key | the tenant's token signing keys (RSA, RS256), current and previous | own table, with `tenant_id`; the private key encrypted with Data Protection ([ADR-0001](adr/0001-tenancy-model.md)) | 2 |
| User | email (unique in its tenant), email verified, names, language, status (invited, active, disabled; derived from the password, the external logins and `disabled_at`), password hash, wrong passwords in a row, security stamp, lockout, whether a second factor is required of them, created and last sign-in times, administrator flag | Identity's `users`, with `tenant_id` | 1 → 2; language and status in 3 ([ADR-0004](adr/0004-admin-api-and-service-clients.md)); `failed_passwords` in 5 ([ADR-0024](adr/0024-password-policy.md)), and `mfa_required` ([ADR-0028](adr/0028-requiring-a-second-factor-for-one-user.md)) |
| Credential | TOTP key and recovery codes; passkeys | Identity's `user_tokens`, the key encrypted with Data Protection and the codes hashed ([ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md)); passkeys in a table of AuthServer's own, `user_passkeys`, with `tenant_id`: public key, counter, name, when added and last used ([ADR-0026](adr/0026-passkeys.md)) | 5 (done) |
| External login | provider connection, upstream subject, when linked and last used | own table `external_logins`, with `tenant_id`; Identity's `user_logins` stays unused ([ADR-0030](adr/0030-upstream-openid-connect-per-tenant.md)) | 6 (done) |
| Directory link | the user, the service client that manages them (empty once it's deleted), the directory's `userName` (unique in the tenant) and `externalId`, whether the directory disabled the user, dates | own table `directory_links`, with `tenant_id` ([ADR-0032](adr/0032-provisioning-users-with-scim.md)) | 7 (done) |
| Session | user, created (`auth_time`), last seen, how they authenticated (`amr`); its id is the `sid` claim. When it ends is computed from its tenant's limits, not stored | own table, with `tenant_id` ([ADR-0002](adr/0002-server-side-sessions.md), amended by [ADR-0029](adr/0029-session-and-token-lifetimes-per-tenant.md)) | 3 (done) |
| Action token | user, purpose, the actions it performs, the client to return to (with invitations), the pending address (with email changes), a hash of the token, expiry, used time | own table, with `tenant_id` ([ADR-0003](adr/0003-stored-action-tokens.md), [ADR-0014](adr/0014-self-service-account-pages.md)) | 3 (done: email confirmation, invitations, resets by administrators, forgot password, email changes) |
| Client | client id (unique in its tenant), kind, secret hash, redirect and sign-out URIs, home URL, allowed scopes and grants, lifetime overrides | OpenIddict's `applications`, with `tenant_id` | 1 → 2 |
| API scope | name, resources (audiences), description | OpenIddict's `scopes`, with `tenant_id` | 1 → 2 |
| Authorization and token | OpenIddict's own records (refresh tokens, codes, grants) | OpenIddict's tables, with `tenant_id` | 1 → 2 |
| Identity provider connection | kind (Entra ID, Google, any OpenID Connect), name, issuer, client id and secret, email domains it serves, whether it creates users, is their only way in, and is trusted for a second factor, enabled | own tables `connections` and `connection_domains`, with `tenant_id`; the secret encrypted with Data Protection ([ADR-0030](adr/0030-upstream-openid-connect-per-tenant.md)) | 6 (done for OpenID Connect) |
| Audit event | time, action, outcome and reason, actor (user, client, operator, anonymous or system), subject, client, IP address, small non-personal data | own table `audit_events`, append-only until its retention ends ([ADR-0006](adr/0006-audit-events.md)) | 3; retention in 5 |
| Email template | message (invitation, email check, password reset…), language, subject and body in plain text with placeholders; AuthServer renders the HTML | own table `email_templates`, with `tenant_id` ([ADR-0016](adr/0016-localization-branding-and-email-templates.md)) | 4 (done) |

```mermaid
erDiagram
  TENANT ||--o{ USER : has
  TENANT ||--o{ CLIENT : registers
  TENANT ||--o{ API_SCOPE : defines
  TENANT ||--o{ IDP_CONNECTION : trusts
  TENANT ||--o{ AUDIT_EVENT : records
  TENANT ||--o{ EMAIL_TEMPLATE : writes
  USER ||--o{ CREDENTIAL : proves
  USER ||--o{ EXTERNAL_LOGIN : links
  USER ||--o| DIRECTORY_LINK : "provisioned as"
  CLIENT ||--o{ DIRECTORY_LINK : manages
  USER ||--o{ SESSION : opens
  USER ||--o{ ACTION_TOKEN : receives
  IDP_CONNECTION ||--o{ EXTERNAL_LOGIN : vouches
  CLIENT ||--o{ AUTHORIZATION : granted
  USER ||--o{ AUTHORIZATION : grants
  AUTHORIZATION ||--o{ TOKEN : issues
```

### Choices inside the model

M1–M3 were decided on 2026-12-12. Step 2's spike confirmed them against OpenIddict 7 (issuer and signing keys chosen per request),
and [ADR-0001](adr/0001-tenancy-model.md) records how. M4 and M5 were decided on 2026-12-14
([ADR-0002](adr/0002-server-side-sessions.md) and [ADR-0003](adr/0003-stored-action-tokens.md), accepted 2026-12-14). M6 and M7 are recommendations.

| # | Question | Recommendation | Why | The other option |
| --- | --- | --- | --- | --- |
| M1 | What is a tenant? | **Decided:** a full boundary: users, clients, scopes, connections, settings | Each customer gets its own rules (MFA, SSO, lifetimes) without conflicts. Isolation can be enforced in the database (a tenant column, EF Core filters and PostgreSQL row-level security, as SGC does) | Users shared by every tenant, with memberships (Keycloak Organizations, Auth0 Organizations). A user in two tenants keeps one account, but whose MFA and SSO rules apply? And users can't be isolated by row |
| M2 | One issuer, or one per tenant? | **Decided:** one per tenant, from the URL: `https://<server>/t/<tenant>` by default, a host name per tenant as an option | The tenant comes from the URL the client was configured with, never from what the user types. A token from tenant A fails validation at an app configured for tenant B, without app code. It's how Keycloak realms and Entra ID work | One issuer with a tenant claim. Simpler for an app that serves every tenant (one configuration), but each app must check the claim, and the server must find the tenant from the client id or a parameter |
| M3 | Where do operators live? | **Decided:** users of the reserved system tenant | No special tables or code paths: an operator signs in like any user, and a service client of the system tenant gets the tenant-management scopes | A separate operators table, with its own sign-in |
| M4 | Server-side sessions? | **Decided:** yes, from step 3 | Ending a user's sessions at once, listing them, the `sid` claim, and back-channel logout later. Today a security stamp change ends a cookie only at its next validation | Cookie-only sessions, ended through the security stamp |
| M5 | Stored action tokens, or Identity's stateless ones? | **Decided:** stored: a hash, one use, a lifetime per link, revocable | A new invitation voids the earlier links (Keycloak can't), disabling a user voids them at once, and each use is audited | Identity's Data Protection tokens: no table, but one lifetime for all, no single use, and revocation only by changing the security stamp |
| M6 | One client per tenant, or clients shared across tenants? | One per tenant at first. A product creates its client in each new tenant through the admin API | Follows from M1 and M2. Each tenant's redirect URIs and secrets stay separate | A client defined once for every tenant: less provisioning, but it crosses the boundary. Revisit if provisioning hurts |
| M7 | Groups? | Not stored for authorization. Later, groups from SCIM or an upstream provider pass through as identity data that apps map to their roles | Keeps "identity only" while letting apps map directory groups | Manage groups in AuthServer: drifts toward authorization |

## 6. What it offers

Status: **Done** (in the code now), **Step N** (the roadmap below), **Later** (not scheduled), **Out** (not planned).

| Area | Feature | Status |
| --- | --- | --- |
| Protocol | Discovery, JWKS, authorization code with PKCE (required), refresh tokens, userinfo, end session | Done |
| Protocol | Signed JWT access tokens (not encrypted), audience from API scopes | Done |
| Protocol | `prompt=none`, `prompt=login`, `max_age` with `auth_time` | Done |
| Protocol | Client credentials, for service clients | Done ([ADR-0004](adr/0004-admin-api-and-service-clients.md)) |
| Protocol | Token revocation (RFC 7009), introspection (RFC 7662) by API clients | Done ([ADR-0005](adr/0005-token-revocation-and-introspection.md)) |
| Protocol | Issuer per tenant, at `/t/<tenant>` | Done |
| Protocol | Device authorization grant, back-channel logout, pushed authorization requests, token exchange | Later, where OpenIddict supports it |
| Accounts | Password sign-in, lockout, email confirmation, the same answer for every failure | Done |
| Accounts | Sign-up asks for no password: its emailed link confirms the address and sets the password | Done ([ADR-0019](adr/0019-registration-sets-the-password-through-its-link.md)) |
| Accounts | Email links as stored action tokens: single use, a lifetime per purpose, a new link voids the old one, opened by GET and used by POST | Done (email confirmation, invitations, resets sent by administrators, forgot password, email changes) |
| Accounts | Server-side sessions: ended at once on sign-out, `sid` in ID tokens | Done |
| Accounts | Sign-up as a tenant setting: closed (the default) or open | Done |
| Accounts | Sign-up limited to email domains | Later |
| Accounts | Invitations: one link verifies the email and sets the password, then offers the way back to the client | Done (admin API and console) |
| Accounts | Disabling and enabling users | Done (admin API) |
| Accounts | Changing a user's names, language and email, and erasing a user, by administrators (the id stays taken) | Done (admin API and console, [ADR-0007](adr/0007-admin-api-users-clients-scopes-tenants.md)) |
| Accounts | Safeguards on administrators' changes: a verified old address is told when someone else changes it; one's own password is asked again to change another administrator's address, send them a link, disable or erase them, or to invite an administrator | Done ([ADR-0011](adr/0011-administrator-takeover-safeguards.md), [ADR-0012](adr/0012-password-to-invite-an-administrator.md)) |
| Accounts | Forgot password; changing one's own password and email | Done ([ADR-0014](adr/0014-self-service-account-pages.md)). Not for an unproven address that a directory gave ([ADR-0033](adr/0033-links-to-an-address-that-a-directory-set.md)) |
| Accounts | Account page: sessions with "sign out everywhere" | Done |
| Accounts | Account page: profile, password, MFA | Steps 3–5 (password and email address done, [ADR-0014](adr/0014-self-service-account-pages.md); authenticator apps done, [ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md); passkeys done, [ADR-0026](adr/0026-passkeys.md)) |
| Accounts | Resending the confirmation email, for an expired link | Done: the sign-in page sends a new link once the password is right ([ADR-0014](adr/0014-self-service-account-pages.md)) |
| Accounts | MFA: TOTP with recovery codes, passkeys; required per tenant or per user | TOTP with recovery codes, required per tenant: done ([ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md)). Passkeys, as a whole sign-in or after a password: done ([ADR-0026](adr/0026-passkeys.md)). Required per user: done ([ADR-0028](adr/0028-requiring-a-second-factor-for-one-user.md)) |
| Tenants | Tenants as rows, a system tenant, isolation in the database (query filters and row-level security) | Done |
| Tenants | Per-tenant settings: languages, password and MFA policy, session and token lifetimes | Steps 3–5 (languages done, [ADR-0016](adr/0016-localization-branding-and-email-templates.md); MFA policy done, [ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md); password length done, [ADR-0024](adr/0024-password-policy.md); session and token lifetimes done, [ADR-0029](adr/0029-session-and-token-lifetimes-per-tenant.md)) |
| Branding | Per tenant: logo, accent color, email sender name, on pages and in emails. The name stays the operators' setting | Done ([ADR-0016](adr/0016-localization-branding-and-email-templates.md)); more colors with themes |
| Branding | Themes: complete looks that operators define and pick for each tenant, such as one per product: colors, a dark variant, fonts and corners, never CSS or HTML. A tenant keeps its own logo and accent color on top | Done ([ADR-0037](adr/0037-themes.md)) |
| Email | One SMTP relay for the whole server. Each tenant may write its own template for each email and language, in plain text with placeholders; the server's defaults apply otherwise | Done ([ADR-0016](adr/0016-localization-branding-and-email-templates.md)) |
| Branding | Deeper changes: an embedding app replaces the pages' layout, with three partial views for the tenant's look, its logo and the navigation. It may replace any page too (a Razor Class Library rule), at its own risk | Done ([ADR-0037](adr/0037-themes.md)) |
| Localization | User pages in the first language the tenant enables among: the one picked on a page, `ui_locales`, the user's setting, `Accept-Language`, the tenant's default. Emails in the recipient's language. French, Haitian Creole and English shipped | Done ([ADR-0016](adr/0016-localization-branding-and-email-templates.md)); the translations reviewed by a native speaker before a release |
| Localization | The console in French and Creole | Later |
| Admin | Admin API v1 (section 7) | Done ([ADR-0004](adr/0004-admin-api-and-service-clients.md), [ADR-0007](adr/0007-admin-api-users-clients-scopes-tenants.md), [ADR-0016](adr/0016-localization-branding-and-email-templates.md)) |
| Admin | Admin console: operators manage tenants, each created with its first administrator; tenant administrators manage their own tenant's clients (service clients too, secrets replaced and clients deleted), scopes and users (search, changes, links, disabling, erasure), invite users, end a user's sessions, read the tenant's audit events, and set its languages, look, email templates and sign-in providers | Done (basic), grows with each step |
| Federation | Upstream OpenID Connect per tenant (Entra ID, Google, any OIDC), chosen by email domain. Users linked by their address within those domains, administrators only by themselves; creating users, making it the only way in, and trusting its second factor are off by default | Built ([ADR-0030](adr/0030-upstream-openid-connect-per-tenant.md)); to be tried with a real Entra directory and a real Google Workspace |
| Federation | SAML 2.0 to customers' identity providers, by the same rules: set up from the provider's metadata document, answers taken once and only when asked for. No encrypted assertions, signed requests or sign-in from the provider's portal | Built ([ADR-0034](adr/0034-sign-in-through-a-saml-identity-provider.md)), tried with a real Keycloak; to be tried with a real Entra directory |
| Federation | LDAP and Active Directory, by the same rules: the directory's password is typed on AuthServer's page, and the directory checks it. Only directories that the operator allows, over TLS, with a limit on wrong passwords below the directory's own. No groups | Built ([ADR-0035](adr/0035-sign-in-with-a-directory-account.md)), tested with a real OpenLDAP; to be tried with a real Active Directory |
| Provisioning | SCIM 2.0 server for users, per tenant: a directory creates, changes, disables and erases them, administrators apart. It enables only those it disabled. An address it gives gets no link that its user asks for, until it's proven | Built ([ADR-0032](adr/0032-provisioning-users-with-scim.md), amended by [ADR-0033](adr/0033-links-to-an-address-that-a-directory-set.md)); to be tried with a real Entra directory |
| Provisioning | Groups from a directory, as identity data (M7) | Later, with an ADR first |
| Provisioning | A long-lived token for directories without client credentials, such as Okta | Later |
| Security | Audit events for sign-ins, failures, account and admin changes, read in the console and the admin API, and kept a year by default | Done ([ADR-0006](adr/0006-audit-events.md)) |
| Security | Rate limits per IP address, typed email address and service client: sign-in, forgot password, registration, client credentials and the admin API. One answer for every refused sign-in | Done ([ADR-0023](adr/0023-rate-limits-and-one-answer-for-refused-sign-ins.md)). Users' token requests, introspection and revocation have none, on purpose |
| Security | Rules for new passwords: a length per tenant, no common password, none of the user's own words. At most 100 wrong passwords in a row, then only a new one works | Done ([ADR-0024](adr/0024-password-policy.md)) |
| Security | Signing keys per tenant | Done |
| Security | Automatic key rotation | Later |
| Operations | Data Protection keys in PostgreSQL (standalone server) | Done |
| Operations | Health endpoints and a container image, built in CI and checked with the contract suite; startup seeding | Done ([ADR-0009](adr/0009-container-image-and-seeding.md)) |
| Operations | The image published with releases; OpenTelemetry | Later |
| Out | Roles, permissions, policies, fine-grained authorization | Out (principle 4) |
| Out | Business profile data about users | Out: apps keep their own user records, keyed by `sub` |
| Out | Being a SAML identity provider for apps, an LDAP server, a billing or SaaS control plane | Out for now |

## 7. Admin API v1

**Built** ([ADR-0004](adr/0004-admin-api-and-service-clients.md), [ADR-0006](adr/0006-audit-events.md),
[ADR-0007](adr/0007-admin-api-users-clients-scopes-tenants.md), [ADR-0016](adr/0016-localization-branding-and-email-templates.md), [ADR-0030](adr/0030-upstream-openid-connect-per-tenant.md)): every row of the table. The API reads AuthServer's own administrators but
doesn't change or erase them, never grants an admin scope, and leaves a client that holds one to the console.

- **What it's for:** products' backends and automation. People use the console, which calls the same Core services.
- **Who calls it:** a service client of the tenant, with client credentials. The tenant is the caller's: a token never acts on another tenant.
  Service clients of the system tenant also reach `/tenants`.
- **Scopes:** `admin.users.read`, `admin.users.manage`, `admin.audit.read`, `admin.clients.manage`, `admin.tenant.manage`, `admin.connections.manage`; `admin.tenants.manage` in the system tenant only. `admin.scim.manage` opens the tenant's SCIM endpoint (`/scim/v2`, [ADR-0032](adr/0032-provisioning-users-with-scim.md)) and nothing here.
- **Shape:** JSON under `/api/admin/v1`. Errors are RFC 9457 problem details with stable codes (`user.email_taken`). Lists use keyset paging.

| Method and path | Does | Scope |
| --- | --- | --- |
| `POST /users` | Create a user: email, names, language, optional id (imports). If the email exists: 409 with the existing user's id | `admin.users.manage` |
| `GET /users/{id}`, `POST /users/lookup`, `POST /users/search` | Read, find by email, list and search (terms and cursor in the body: no email address in a URL) | `admin.users.read` |
| `PATCH /users/{id}` | Names, language, email, as a merge patch (a new email is unverified, and ends sessions) | `admin.users.manage` |
| `POST /users/{id}/disable`, `/enable` | Disable: ends sessions, revokes tokens, voids pending links. Enable undoes the status only | `admin.users.manage` |
| `DELETE /users/{id}` | Erase the user: their data is wiped and their row stays, so the id stays taken and a given id never brings back their `sub` | `admin.users.manage` |
| `POST /users/{id}/action-email` | Send a link: `verify_email`, `set_password` (an invitation is both), with the client to return to and a lifetime. Voids earlier links for the same actions | `admin.users.manage` |
| `GET /users/{id}/sessions`, `POST /users/{id}/sessions/end` | List and end sessions, revoking the user's tokens | `admin.users.read`, `admin.users.manage` |
| `GET /audit-events?userId=&action=&since=&cursor=` | The tenant's audit events, newest first | `admin.audit.read` |
| `GET/POST/PATCH/DELETE /clients…`, `POST /clients/{id}/secret` | Manage clients, replace a secret (shown once; the old one's tokens stop) | `admin.clients.manage` |
| `GET/POST/PATCH/DELETE /scopes…` | Manage API scopes; one a client is allowed isn't deleted | `admin.clients.manage` |
| `GET/PATCH /tenant`, `PUT/DELETE /tenant/logo` | The caller's tenant: languages, accent color, email sender name, logo, whether a second factor is required, the length of passwords, how long sessions and tokens last | `admin.tenant.manage` |
| `GET /tenant/email-templates`, `GET/PUT/DELETE /tenant/email-templates/{message}/{language}` | The tenant's own email templates, and the one in effect | `admin.tenant.manage` |
| `GET/POST/PATCH/DELETE /connections…` | The tenant's connections to identity providers; the secret goes in and never comes out | `admin.connections.manage` |
| `GET/POST/PATCH /tenants…` | Create (with its first administrator, who gets an invitation), change, suspend, list, read | `admin.tenants.manage` |

SGC's port maps onto it without anything SGC-specific: create or find (`POST /users`, then `POST /users/lookup`), send the set-up email (`action-email`
with both actions), enable or disable, end sessions.

A **contract test suite** for this API ships with AuthServer, so a consumer's adapter can run it against a real server, as SGC does with Keycloak.
It is `tests/AuthServer.ContractTests` ([ADR-0008](adr/0008-contract-suite.md)): HTTP only, against the real host in CI, or against a
consumer's own server given by environment variables.

## 8. Roadmap

The order, agreed on 2026-12-12: skeleton, tenancy, admin API, localization and branding, MFA, upstream OIDC, SCIM, SAML, LDAP.
Themes were added at the end on 2026-12-27.

| Step | Content | Exit test |
| --- | --- | --- |
| 1 | **Skeleton** on .NET 10 and OpenIddict 7: the four projects, code flow, sessions, admin pages, tests | Done: 33 tests pass |
| 2 | **Tenancy:** a spike on M1–M3, then an ADR, then tenants, the system tenant, the issuer and signing keys per tenant, `tenant_id` and row-level security on every table, uniqueness per tenant, sign-up setting. The Initial migration is rebuilt (no production data yet) | Done ([ADR-0001](adr/0001-tenancy-model.md), accepted 2026-12-12): 114 tests pass, including two tenants' users, clients, codes, refresh tokens and sessions refused across the boundary, and row-level security checked in SQL |
| 3 | **Admin API v1 and invitations:** service clients, client credentials, revocation and introspection, action tokens and their pages, server-side sessions, audit events, problem details, the contract suite; the console for tenant administrators. In progress: server-side sessions and stored action tokens are done ([ADR-0002](adr/0002-server-side-sessions.md), [ADR-0003](adr/0003-stored-action-tokens.md)); service clients, client credentials, the admin API's users endpoints and invitations are built ([ADR-0004](adr/0004-admin-api-and-service-clients.md)); revocation and introspection, with API clients, are built ([ADR-0005](adr/0005-token-revocation-and-introspection.md)); audit events are built ([ADR-0006](adr/0006-audit-events.md)); the rest of the admin API, users, clients, API scopes and tenants, is built, with the console's matching pages ([ADR-0007](adr/0007-admin-api-users-clients-scopes-tenants.md)); the contract suite is built ([ADR-0008](adr/0008-contract-suite.md)); a container image, health endpoints and startup seeding are built, and CI runs the contract suite against the seeded image ([ADR-0009](adr/0009-container-image-and-seeding.md), [ADR-0010](adr/0010-seeding-and-tenants-changes.md)); safeguards against an administrator taking over another's account are built ([ADR-0011](adr/0011-administrator-takeover-safeguards.md), [ADR-0012](adr/0012-password-to-invite-an-administrator.md)); users' own account pages, forgot password, a new confirmation link and changing one's password and email address, are built ([ADR-0014](adr/0014-self-service-account-pages.md)) | SGC's port contract passes against AuthServer |
| 4 | **Localization and branding:** resources for pages and emails in fr, ht, en; tenant languages; per-tenant branding; tenants' own email templates (an ADR first: the template engine must be sandboxed, since tenants write the text). Built ([ADR-0016](adr/0016-localization-branding-and-email-templates.md)): no template engine, plain text with placeholders that AuthServer renders; a user's names only in an administrator's password link, to a confirmed address ([ADR-0017](adr/0017-names-only-to-proven-addresses.md), [ADR-0018](adr/0018-names-only-in-administrators-password-links.md)) | An invitation in Creole, in the tenant's look. Passes (`EmailLanguageTests`); the French and Creole texts await a native speaker's review before a release |
| 5 | **MFA and hardening:** TOTP, recovery codes, passkeys, MFA policy, password policy, rate limiting. Built: authenticator apps (TOTP), recovery codes and a tenant's requirement are built ([ADR-0021](adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md)); rate limits and one answer for every refused sign-in are built ([ADR-0023](adr/0023-rate-limits-and-one-answer-for-refused-sign-ins.md)); the password policy is built ([ADR-0024](adr/0024-password-policy.md), amended by [ADR-0025](adr/0025-short-common-words-and-the-password-check.md)); passkeys are built ([ADR-0026](adr/0026-passkeys.md), amended by [ADR-0027](adr/0027-keeping-a-required-second-factor.md)); the retention of audit events is built ([ADR-0006](adr/0006-audit-events.md)); a requirement for one user is built ([ADR-0028](adr/0028-requiring-a-second-factor-for-one-user.md)); each tenant's session and token lifetimes are built ([ADR-0029](adr/0029-session-and-token-lifetimes-per-tenant.md)) | A tenant that requires MFA can't be entered without it. Passes for authenticator apps (`MfaRequirementTests`) and passkeys (`PasskeySecondStepTests`) |
| 6 | **Upstream OpenID Connect** per tenant: Entra ID, Google, generic; routing by email domain; linking rules. Built ([ADR-0030](adr/0030-upstream-openid-connect-per-tenant.md), amended by [ADR-0031](adr/0031-an-address-whose-provider-is-required.md)), with its console pages, its admin API and the account page | A tenant's users sign in with their Entra ID accounts. Passes with a provider made for the tests (`ProviderSignInTests`); left: by hand, with a real Entra directory and a real Google Workspace |
| 7 | **SCIM 2.0** (before SAML: enterprise buyers ask for SSO with SCIM). Built for users ([ADR-0032](adr/0032-provisioning-users-with-scim.md), amended by [ADR-0033](adr/0033-links-to-an-address-that-a-directory-set.md)): `/t/<tenant>/scim/v2`, called by a service client with a scope of its own, and its console pages. Groups and Okta's long-lived token are follow-ups | Entra ID provisions and deprovisions users. Passes with Entra's documented requests (`ScimUsersTests`, `ScimContractTests`); left: by hand, with a real Entra directory |
| 8 | **SAML 2.0** to customers' identity providers. Built ([ADR-0034](adr/0034-sign-in-through-a-saml-identity-provider.md)): a fourth kind of connection, by step 6's rules, pages and admin API, with ITfoxtec.Identity.Saml2 for the documents and signatures | Sign-in through a SAML identity provider. Passes with a provider made for the tests (`SamlSignInTests`, `SamlFlowTests`), and by hand on 2026-12-28 with a real Keycloak 26.8.2 in Firefox 162; left: by hand, with a real Entra directory |
| 9 | **LDAP / Active Directory.** Built ([ADR-0035](adr/0035-sign-in-with-a-directory-account.md), [ADR-0036](adr/0036-what-a-directory-counts-and-the-service-accounts-password.md)): a fifth kind of connection, by step 6's rules, pages and admin API, with a small LDAP client of our own | Sign-in with a directory account. Passes with a directory made for the tests (`DirectorySignInTests`, `DirectoryGuessesTests`) and a real OpenLDAP 2.6.15 (`RealDirectoryTests`); left: by hand, with a real Active Directory |
| 10 | **Themes.** Built ([ADR-0037](adr/0037-themes.md)): named looks that operators define in the server's configuration (colors, a dark variant, fonts, corners), one picked for each tenant, whose own logo and accent color still apply. Neither tenants nor themes hold CSS or HTML: on a sign-in page it could hide a warning or imitate other content | Two tenants of one server show two products' looks, on their pages and in their emails. Passes (`ThemesTests`), and seen in Firefox on 2026-12-29, in light and dark |

**The first version didn't have to wait for step 10,** since nothing depends on it.

Across all steps: the OpenID Foundation's conformance suite (Basic OP, Config OP, RP-Initiated Logout) runs from step 2 on,
and an outside security review comes before the first production use.

## 9. Decisions and open questions

Decided with the project owner on 2026-12-12:

- **Tenancy:** a tenant is a full boundary, with its own issuer at `https://<server>/t/<tenant>`. Operators are users of the system tenant (M1–M3).
- **License:** Apache-2.0 (`LICENSE`), so that any product, open or closed, can embed AuthServer. Its patent grant suits enterprise buyers.
- **Order:** localization and branding before MFA, and SCIM before SAML (section 8).
- **Tenant administrators** work in AuthServer's own console.
- **Email:** one SMTP relay for the whole server. Tenants may write their own templates.

Decided with the project owner on 2026-12-14:

- **Server-side sessions and stored action tokens** (M4, M5): [ADR-0002](adr/0002-server-side-sessions.md) and
  [ADR-0003](adr/0003-stored-action-tokens.md).

Decided with the project owner on 2026-12-27:

- **Themes are on the roadmap** (step 10), and the first version could ship without them. What a theme holds: [ADR-0037](adr/0037-themes.md) (2026-12-29).

Still open:

1. **M6–M7:** a client per tenant, groups as pass-through identity data.
2. **The name.**

## Follow-ups

- The OpenID Foundation's conformance suite was planned from step 2 on and isn't set up yet. It needs a reachable test deployment.
- ADR-0005's follow-up: an index on tokens' and authorizations' subject if ending a user's sessions gets slow. (Revocation and
  introspection stay without a rate limit, ADR-0023.)
- ADR-0007's follow-ups: re-inviting a tenant's first administrator
  from the operators' tenant, the way back for a tenant whose administrators are all lost; a trigram index for user search when
  a tenant needs it.
- The console can't yet make an existing user an administrator of their tenant, or take that away: only an invitation sets it.
  When it can, giving the flag asks for one's password (ADR-0012).
  An administrator can't disable or erase themselves, or change their own email address, so a tenant keeps one, unless two
  administrators remove each other at once (found while building the console's user pages, 2026-12-15). Their own account
  page changes their address once the new one is verified (ADR-0014).
- ADR-0011's follow-ups: typing one's password
  again becomes proving it with the strongest factor (step 5), or through the upstream provider (ADR-0030's follow-up). Since ADR-0021
  (2026-12-19), a user with an authenticator app types a code with the password; without one, a browser's password manager can
  still fill the password asked again, on a computer left unlocked.
- ADR-0021's follow-ups: security notices by email (an authenticator added or removed, a recovery code used), as new messages;
  a tenant's `mfa` in the seed file; `acr`
  and `acr_values`. Passkeys are done (ADR-0026), and so is a requirement per user (ADR-0028). Found while building it (2026-12-19): refreshing the session cookie kept only the first of
  its `amr` claims, unseen while sessions had one method; fixed, and checked by `MfaRequirementTests`. Found in its security
  review (2026-12-21) and fixed, each with a test: wrong codes sent at once counted once, and a code accepted before a later
  one was let in again. A user's codes are now checked under a lock on their row (`IUserLockStore`), and every code accepted
  in the last 5 minutes is refused (ADR-0022 amends the ADR's text).
- ADR-0030's exit test, by hand: a real Entra directory and a real Google Workspace. To check there: the exact issuer of a directory,
  Entra's `amr`, `xms_edov` and `oid` as optional or default claims, and what `prompt=login` and `select_account` do.
- ADR-0030's follow-ups: proving it's you through the provider where the password is asked again, for users without one; signing out
  at the provider too, and hearing of a sign-out there; a certificate or a federated credential instead of a client secret, and a warning
  before a secret expires; checking the provider's `auth_time` when an app asks for a fresh sign-in; groups as identity data (M7), with
  provisioning; connections in the seed file; an HTTP proxy for calls to providers; ending the sessions a connection opened when it's
  disabled or deleted; providers that require pushed authorization requests.
- Found in ADR-0030's security review (2026-12-27). Fixed, each with a test: a link to another provider, made before a user's new address
  was proven by their provider, stayed a way in; an ID token whose header named an algorithm but whose signature was empty was
  accepted, as OpenID Connect allows over TLS; a user whose provider is required could leave the rule by changing their own address
  ([ADR-0031](adr/0031-an-address-whose-provider-is-required.md)); and a link to another provider still signed in a user whose own
  provider is required. Left: when a user sets a password from an emailed link, the page says that their passkeys still sign in, but
  not that their links to providers do.
- Found while building ADR-0030 (2026-12-27) and fixed, with a test: a lockout refused users at the authorization and token endpoints
  whatever had opened their session, so wrong passwords typed by anyone kept a user with a passkey out of their apps. A lockout now stops
  only what a password opened, as ADR-0026 says.
- ADR-0035's exit test, by hand: a real Active Directory. To check there: the service account by its full name and by its user name,
  `objectGUID`, a search from the top of a domain (its references to other servers), a certificate from the domain's own authority, the reasons
  in a refusal's text (a disabled, a locked and an expired account), and that 5 wrong passwords here leave the Windows account open.
- ADR-0035's follow-ups: **people who left**, first in line: asking the directory regularly about linked users, and disabling those who
  are gone, as SCIM does; only the members of a group; several servers for one connection, tried in turn; `StartTLS`; proving it's you with
  the directory's password where a password is asked again; an email to administrators when the service account is refused (ADR-0036).
- Found in ADR-0035's security review (2026-12-29) and fixed, each with a test (`LdapProviderTests`, `DirectoryGuessesTests`). A very long password told
  who is in the directory, which hung up only when it was sent for someone. A sign-in that waited its turn went on with the connection as it
  was before: turned off since, or an old server with the new service account's password. A directory that didn't answer held the places of
  every sign-in from its IP address. Spaces around an address got around the limit per address. An answer "there are more" with one person in
  it was taken as that person. The 30 minutes started before the directory's own. A refusal on an administrator's link page left no event.
  A TLS version that doesn't match was reported as a wrong certificate. Three more changed the ADR's rules
  ([ADR-0036](adr/0036-what-a-directory-counts-and-the-service-accounts-password.md), `DirectoryAccountTests`): a password that got no answer in time wasn't
  counted; the service account's own refusals weren't either, so a stranger could keep it locked once its password had changed; and its password
  followed the connection to another server, or to other certificates, without being typed again.
- Found in ADR-0036's security review (2026-12-29) and fixed, each with a test. A directory that was down let anyone write audit events without end,
  2,488 in 10 seconds from one address: it now leaves one for each connection and address every 15 minutes. Refusals of the service account's old
  password, still on their way, stopped the new one. An address that Identity can't normalize gave an error page. The console kept the password typed
  for a server that the operator had just taken off the list, and would have sent it to the old one.
- Left as they are, and worth a decision after some use (ADR-0036): while nothing was refused, a service account's password that gets no answer
  isn't counted, so with a wrong password **and** a directory slower than 10 seconds the number doesn't hold; and after one refusal, four without an
  answer stop everyone's sign-in through that connection for 30 minutes, since they count as a person's do.
- Left as they were in that review: nothing limits the calls to one directory from many IP addresses, since a limit would let anyone stop
  everyone's sign-in there; two right passwords for one person at the same moment can also forget a wrong one that came just after.
- ADR-0034's exit test, the part left: a real Entra directory, by hand. To check there: the default claims and `objectidentifier` as the
  subject attribute, `authnmethodsreferences` after a second factor, `ForceAuthn`, and replacing the certificate.
- ADR-0034's follow-ups: reading the certificates from the provider's metadata address, kept up to date; signed requests and encrypted
  assertions, with a key for each tenant; an answer that the provider started, turned into a normal request; signing out at the
  provider too.
- Found in ADR-0034's exit test with Keycloak (2026-12-28): importing AuthServer's metadata document turns on **Client signature
  required** there, though the document says that requests aren't signed. The README says to turn it off. And an answer that the
  provider started came without a `RelayState`, so the log called it no answer at all: fixed, with a test.
- Found in ADR-0034's security review (2026-12-28) and fixed, each with a test. A document of 190 KB that declares thousands of names took
  about three seconds to refuse, and nothing limited how many an address sent at once: an element now has 64 attributes at most, those of
  the elements around it included, and a check takes one of the address's places (ADR-0023). The slowest document found since takes less
  than half a second. An answer that says the person gave up wasn't counted for its address, though anyone can write one and each leaves an
  audit event, OpenID Connect's too. An answer that reports a failure around a signed assertion was refused only because the library failed
  on it. Left as they were: the response's `Destination` isn't compared, since the signed `Recipient` says the same; an assertion
  without an `AuthnStatement` is accepted; and nothing checks that a provider asked again when told to (`AuthnInstant`), as for OpenID
  Connect.
- ADR-0029's follow-ups: lifetimes per client (the client's "lifetime overrides"); longer session limits with "Keep me signed in"; a
  ceiling set by the operators for every tenant, if one must be lower than the fixed bounds; lifetimes in the seed file, with the
  tenant's `mfa`. The lifetimes of emailed links stay the server's.
- ADR-0028's follow-ups: a second factor required of all of a tenant's administrators, as a third value of `mfa`; `mfaRequired` for a
  user in the seed file, with the tenant's `mfa`; an email to a user when a second factor becomes required of them, with ADR-0021's
  other notices; requiring a passkey rather than any second factor (also ADR-0026's).
- ADR-0026's follow-ups: accounts without a password, and a tenant setting that asks for a passkey rather than any second factor; a
  passkey where the password is asked again; a passkey as the setup at the first sign-in, with recovery codes; telling the browser
  when a passkey is removed or an address changes; a tenant's rule on which authenticators it accepts; passkeys shared between a
  server's host names; a browser test in CI; renaming a passkey; ADR-0021's other email notices, on the model of `passkey_added`.
  Its script was checked in Chromium 153 with a virtual authenticator (2026-12-26). Firefox and Safari are still to be checked by
  hand before a release.
- Found while reviewing ADR-0026 (2026-12-26) and fixed before its merge, each with a test (`PasskeyAccountTests`). A page that adds a
  passkey, left open for up to ten minutes, still added one after a new password, and brought back one just removed: its challenge now
  holds the user's security stamp. A character that PostgreSQL's text can't hold, or one passkey sent for two users at once, gave an
  error page. The new pages took the password, codes and passkeys' answers as parameters of their handlers, which Razor Pages logs at
  Trace (`TraceLoggingTests`). An administrator's reset that failed once the passkeys were removed left the user's sessions open
  (`PasskeyAdministrationTests`).
- ~~A user could remove their only second factor where the tenant requires one~~ (from the same review): done
  ([ADR-0027](adr/0027-keeping-a-required-second-factor.md), 2026-12-27), as ADR-0021 has it for an authenticator app. Its follow-up:
  replacing a passkey in one step, with one password.
- ~~For a signed-in user, the page header's "Sign out" button and language picker answered 400~~ (found while building ADR-0026,
  older than it): fixed on 2026-12-27 (`PageHeaderTests`). The header's antiforgery token named the signed-in user, and the pages
  that received it read the request as anonymous. Where the page sees the session's user, the header now posts to the account page.
  Its follow-up: new recovery codes are shown once, and picking a language on that page leaves it. The user can make new codes.
- Found while making the tests run in parallel (2026-12-27): with 48 clients deleted at the same moment, about one deletion in a
  hundred uses up its 6 retries (ADR-0008) and answers 500. The client stays, and can be deleted again. More retries, or an
  answer that asks to try again, needs an ADR that amends ADR-0008.
- ADR-0012's follow-up: the existing administrators hear of a new one, as a new email message (ADR-0016's follow-ups).
- ADR-0013's follow-ups: end a user's earlier links only once the new email has gone (a failed attempt ends them today);
  tenant creation's answer when the first administrator's invitation can't be sent. Forgot password gives that administrator a
  way in (ADR-0014), but the admin API's 500 stays until its answer is decided, which changes the contract.
- ADR-0015's follow-up: link emails that can't be sent are results, and nothing makes a caller read one but the test each caller
  has. If a forgotten check slips through, consider an analyzer that requires reading `ActionEmail`'s results (CLAUDE.md rule 8).
- ADR-0014's follow-ups: tell the address when its password changes, as a new email message (ADR-0016's follow-ups). A durable
  outbox if new notices need emails that survive a restart; until then a forgot-password email
  waiting in memory is lost if the server stops before sending it, or if the queue is full. The interval between links is
  checked before the link is issued, not in one unit with it, so requests sent at once can each get a link: it holds back
  floods, not every second email (found while building ADR-0014, 2026-12-18).
- Found in ADR-0014's security review (2026-12-18): anyone who knows an address can ask "forgot password" for it, which voids
  an unused invitation or reset link an administrator sent (a new link voids the old one, ADR-0003); the new link lasts an
  hour and has no way back to the app, and asking again each interval keeps it that way. Letting a link the user asks for
  leave an administrator's alone needs an ADR. If the browser hangs up while the sign-in page sends a confirmation link, the
  link may stay unsent, and the interval holds back the next one for 5 minutes. Two users changing to the same address at
  once: the second to use their link hits the unique index after the link is spent, and gets an error page; the data stays
  right.
- Found in ADR-0011's security reviews (2026-12-15): if ending the sessions fails after an address change (a database fault; a
  concurrent write to the same user no longer does, since 2026-12-25), the old address is still told but `user.updated` isn't
  recorded, and a retry finds nothing to change. The SMTP sender keeps
  MailKit's default timeout (two minutes per step), which an email sent during a request, such as the notice, waits through.
  Suspending a tenant from the operators' console asks for no password; another operator can lift it.
- ADR-0016's follow-ups: the console in French and Creole; a `locale` claim from the user's language, under `profile`, if a
  consumer needs it; seed files that set a tenant's languages, branding and templates; a test email from the template editor;
  the notices earlier ADRs waited for (a password changed, a new administrator), each a new message;
  the logo attached to emails (`cid:`) if remote images prove a problem; languages an embedding app adds. A native
  speaker reviews the French and Creole texts before a release.
- Found while building ADR-0016 (2026-12-18): registration doesn't save the page's language as the new user's, so their
  emails go in the tenant's default until they pick a language signed in or an administrator sets one; decide whether it
  should. An app that embeds AuthServer in globalization-invariant mode must set `PredefinedCulturesOnly` to `false`, or every
  AuthServer page fails (README); a startup check could say so at once. MSBuild knows no `ht` culture: the project files build
  the Creole satellite assemblies and copy them to referencing projects themselves, and packages of the libraries, once they
  exist, must carry them too. After a failed use of an emailed link, the Action page's address no longer holds the token, so
  picking a language there shows "link not valid" though the link still works: the picker could carry the posted token.
- Found in ADR-0016's security review (2026-12-18): `{{first_name}}` and `{{last_name}}` were offered in emails to addresses
  no one has proven, so someone could put words of their choosing into a tenant's email to any inbox. Decided and built in
  [ADR-0017](adr/0017-names-only-to-proven-addresses.md) (2026-12-18): names only in emails to an address the user proved.
  Its security review (2026-12-19) found that a proven address doesn't mean its owner chose the names, so
  [ADR-0018](adr/0018-names-only-in-administrators-password-links.md) keeps them only in an administrator's password link.
  Follow-up: if consumers ask for emails that greet by name, a later ADR can offer a value nobody else can choose.
- Found in ADR-0017's security review (2026-12-19), for its own ADR: registration's link only verified the address, so the
  password of whoever registered it survived the owner's confirmation (ADR-0004's "accounts registered by someone else").
  Decided and built in [ADR-0019](adr/0019-registration-sets-the-password-through-its-link.md) (2026-12-19): registration
  asks for no password, and its link confirms the address and sets the password. Its follow-ups: registering an address
  that an unfinished registration holds could send it a new link and answer as a new registration, which would help the
  address's owner and hide that the account exists; unfinished registrations could expire, freeing their addresses.
- Found in ADR-0019's security review (2026-12-19): a seeded user with a `password` but without `emailVerified` was another
  account whose password predated the proof of its address (ADR-0019 names only addresses an administrator changed): whoever
  knew the seed password signed in, the sign-in page sent a confirmation link, and the password survived the owner's click.
  Decided and built in [ADR-0020](adr/0020-seeded-passwords-need-a-verified-address.md) (2026-12-19): seeding refuses a
  password without `"emailVerified": true`. Using a link took two saves (the address confirmed, then the password set), so a
  failed second one left the address confirmed with the old password: one save since 2026-12-25. Setting a password through a
  link doesn't clear a lockout, so failed sign-ins on an
  unfinished registration or invitation can make its owner wait a few minutes: the page says so (ADR-0023). The console's "Send the
  invitation again" shows for a user who registered and was never invited.
- ADR-0006's follow-ups: an export or stream for a SIEM; a user's view of their recent sign-ins; new events as features land. The
  retention setting and its sweep are done (2026-12-27): one setting for the whole server. A retention of a tenant's own, if
  customers with different legal terms share a server, needs an ADR.
- ADR-0037's follow-ups: a font file for a theme, served by AuthServer; a theme's own logo, for tenants without one; a tenant's second logo
  for dark surfaces; themes in the database, edited in the console; the list of themes in the admin API. The question found while planning
  themes (2026-12-27), what an app that replaces the layout may call, is answered: three partial views, with a test (`EmbeddedLayoutTests`).
- ADR-0008's follow-ups: CI running the latest release's suite against the current code once releases exist; a package of the
  suite if consumers ask.
- ADR-0009's follow-ups: publish the image to GitHub Container Registry with the first release (version tags, an SBOM, a
  signature); a way to run the migrations alone, so production doesn't migrate at startup; automated updates of the base images'
  digests and of the CI actions; OpenTelemetry; the first consumer's own seed file and test fixture, once the image is published.
- ADR-0010's follow-up: if seeded items that someone deleted keep coming back from the seed file, remember what seeding created
  (a tenant-owned table), so a deleted item isn't made again (decided with the owner after the security review of ADR-0009,
  2026-12-15).
- ~~Account enumeration on the sign-in page~~: done (ADR-0023, 2026-12-26). A locked account's own text and a known account's slower
  answer told which addresses have accounts. Every refused password now gets one text after one password hash. A user who sets a
  password through a link while locked out is told to wait, since the sign-in page no longer says so.
- ADR-0023's follow-ups: registration, in tenants with open sign-up, still says when an address is taken (hiding it changes ADR-0019,
  so it needs its own ADR); forgot password answers a few milliseconds later for a known address, which looking the account up in
  the background would end; a limit on password hashes for the whole server, against floods from many IP
  addresses; remembering browsers that signed in before, so others behind the same IP address can't stop them; metrics on refusals.
  Also, from its security review: after a change of the password hasher's settings, a wrong password on an account that hasn't
  signed in since takes a different time from an unknown address.
- ADR-0024's follow-ups: an operator's option to check new passwords against Pwned Passwords, which would catch leaked passwords
  that aren't common; an administrator's way to block a password at once; asking for a new password after a right one that no longer
  meets the rules; an email to the owner when their password is blocked, with the other security notices (ADR-0021); more iterations
  for Identity's hash, which doubles the cost of each check that ADR-0023 limits; a button that shows the password while typing, which
  needs a script; `passwordMinLength` in the seed file, with `mfa`.
- ~~Short common words with digits around them pass~~: done ([ADR-0025](adr/0025-short-common-words-and-the-password-check.md),
  2026-12-26). ADR-0024's list started at 8 characters, so `dragon` and nine digits passed. It now has the most used words of 4 to 7
  characters too. Its follow-ups: before the first release, stop checking a password as typed when NFC changes its text, unless
  passwords set before ADR-0024 are worth keeping; common Haitian Creole words, if a source with a usable license is found.
  Its security review (2026-12-26) found nothing to fix. Besides the ADR's examples of what still gets through, an accent or
  separators inside a common word hide it too (`Dragón123456789!`, `d.r.a.g.o.n.12345`).
- Found while building ADR-0024 (2026-12-26) and fixed, with a test: when the console refused a logo, the settings form came back with
  two-step sign-in shown as optional, whatever was stored, and saving it would have ended the tenant's requirement (in ADR-0021's code).
- Found in ADR-0032's security review (2026-12-28) and fixed, each with a test. A leaked directory secret took accounts over with "forgot
  password" (ADR-0033, `DirectoryAddressTests`); one directory could erase a user whom another had just taken over; SCIM bodies had no size
  limit of their own. Left as they were: the admin API's bodies have none either, only the web server's; a client deleted between its
  token's check and the save probably gives a 500, and the next request gets 401.
- Found in ADR-0033's security review (2026-12-28), for an ADR of its own: with two connections in a tenant, someone who holds the directory's secret and has an
  account at one provider can take over a user who is linked to the other, `required` or not: the user's address is moved into the first
  one's domains, and signing in there links them and removes the other link. ADR-0033 accepts the insider at a provider, but says that whoever runs
  the provider can sign in as these users anyway, which isn't so for the other provider's. Refusing to link by address a user whom a directory manages,
  whose address is unproven and who is linked elsewhere would close it. The cost: someone who really moves from one provider to the
  other waits for an administrator to remove the old link. Also, the sign-in page tells such a user that their organization changed their
  address, which isn't so for someone who never confirmed the one they registered with.
- Found in ADR-0024's security review (2026-12-26) and fixed, each with a test. Normalizing a password to NFC takes the square of the
  number of marks on one letter: one sign-in, from anyone, could keep a processor busy for hours. More than 30 marks in a row is now
  text that has no NFC: refused in a new password, checked as typed at sign-in. So a very long password costs no more to check, as the
  ADR says. Startup checked the seed file's password for users who exist too, so a tenant that asked for longer passwords, or an
  upgrade, would have stopped the next start: it now looks them up first. A password hashed before the ADR from accents sent as
  characters of their own no longer matched: text that NFC changes is now checked as typed too. That's two hashes, whatever the
  account and the answer. A name with digits of its own (`Acme 360`) passed once more digits followed it. An invited user, who has
  no password, could be shown as blocked.
  ADR-0025 says what the check does since.
- Also from that review, older than ADR-0024: an email address with U+FFFE in it, or one of about 300 characters that isn't all ASCII, makes the
  sign-in page's own password form answer 500 (it can't be normalized; nothing is slow, and the error doesn't hold the address). A length limit, as "forgot password"
  has, stops the marks but not U+FFFE, which may reach "forgot password" and the admin API's lookup too: each should answer as it
  does for an unknown address.
- Found in ADR-0023's security review (2026-12-26) and fixed, each with a test. A sign-in with an unknown address waited for a second
  place when the account was created meanwhile: four of those, sent on purpose, stopped every sign-in from their IP address
  (`SignInLimitTests`). Failures that kept coming four at a time got four times the budget, since only the first was counted: they are
  now all counted, and paid back before the budget allows one more. Behind two proxies in a row, both named, every user still
  counted as the outer one: `ForwardedHeaders:ForwardLimit` says how many there are, and the server warns (`ClientAddressLimitTests`).
  One cost: Identity's sign-in metric no longer counts unknown addresses; the audit events do (`unknown_account`).
- ~~Parallel guesses get around the lockout~~: done (ADR-0022, 2026-12-25). Of 40 passwords sent at once, one failure was
  counted and the right one signed in. Each attempt's failure is now counted while holding the user's row, for passwords as for
  codes. Two costs: Identity's `check_password_sign_in` metric is no longer reported (the sign-in and `check_password` ones are),
  and an Identity upgrade must be compared with `AuthServerSignInManager.CheckPasswordSignInAsync`, which repeats Identity's order.
- Found in ADR-0022's security review (2026-12-25) and fixed, each with a test (`ChangesMeetingAttemptsTests`). A code, a setup
  or a password asked again that waited for the user's row went on with the user as read again, new security stamp included: one
  sent just before a disable or a password reset still opened a session, or sent an email change link (in ADR-0021's code). Such
  a request now compares its stamp first. And a wrong password counted between the two saves of a password reset, an address
  change or an authenticator's removal stopped it halfway: an error page, the tokens not revoked and the events missing (the
  old cookies were refused already, by their stamp). `SessionService.EndAllAsync` now rotates the stamp while holding the row,
  and a caller that hangs up after that no longer stops it. Left as it was: a wrong password counted between a link's reading the user and its
  one save makes the link answer that the account couldn't be updated, and the link is used up; nothing is half done, and
  lockout allows five such per five minutes. Using the link while holding the row would close it.
- Under the `profile` scope alone, tokens and userinfo carry the user's email address: `preferred_username` is the user name,
  which is the email, and `name` falls back to the email when the user has no full name. Decide what `profile` should reveal
  without the `email` scope (found while reviewing ADR-0005, 2026-12-14).
- ADR-0001's other follow-ups: key rotation, a host name per tenant,
  and optionally a separate migrations role.
- Sweeps for expired sessions, spent action tokens (with their pending addresses, ADR-0014), and OpenIddict's old and revoked
  tokens and authorizations. Under row-level security each runs tenant by tenant (ADR-0002, ADR-0003), as the audit events' does
  (`AuditSweeper`). Also `directory_attempts` and `answered_requests`, which only the tenant's next attempt or answer clears (ADR-0035, ADR-0034), except
  a service account's row, which stays until its password is accepted or replaced (ADR-0036).
- Embedding: `AddIdentityCore` configures the app-wide `IdentityOptions` (lockout, confirmed email, unique email). A host app that
  uses Identity itself shares them, and `PasswordHasherOptions` (iterations). Password rules are no longer shared (ADR-0024). The security stamp validators and their options are no longer shared (ADR-0002).
