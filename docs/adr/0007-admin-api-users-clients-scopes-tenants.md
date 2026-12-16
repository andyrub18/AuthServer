# ADR-0007: The rest of the admin API v1: users, clients, API scopes and tenants

- **Status:** Accepted, amended by [ADR-0011](0011-administrator-takeover-safeguards.md)
- **Date:** 2026-12-14
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) section 7 and roadmap step 3; [ADR-0004](0004-admin-api-and-service-clients.md) (extended: its
  follow-ups), [ADR-0006](0006-audit-events.md) (extended: new actions and an actor type), [ADR-0001](0001-tenancy-model.md),
  [ADR-0002](0002-server-side-sessions.md), [ADR-0003](0003-stored-action-tokens.md), [ADR-0005](0005-token-revocation-and-introspection.md)

## Context

- **ADR-0004 built the first slice** of the admin API: create, read and look up users, disable and enable them, list and end their
  sessions, and email them links. ADR-0006 added the audit events. Its follow-ups list the rest of section 7:
  - list and search users, with search terms kept out of URLs;
  - change and delete users, a deleted user's id staying taken, so it never brings back their `sub`;
  - clients and API scopes, with secret rotation;
  - the caller's tenant, and tenants for the operators' tenant;
  - keyset paging.
- **What it's for** (vision, section 7): products' back ends and automation. People use the console, which calls the same Core services.
- **What exists to build on:**
  - `UserAdminService`, `ClientService`, `ScopeService` and `TenantService` in Core. The console calls them.
  - `AdminApiResults` (the API's own JSON, problems with codes) and `AdminScopes`.
  - `SessionService.EndAllAsync`, which rotates the stamp, ends sessions and revokes grants and tokens.
  - Audit events for every change (ADR-0006).
  - The console's tenant creation, which invites the new tenant's first administrator. Its page does that work itself today.
- **Constraints:**
  - CLAUDE.md rule 3: AuthServer's administrator flag is never set or returned by the admin API, and the API doesn't change administrators
    (ADR-0004).
  - Rule 5 and ADR-0001: every table but two is tenant-owned under row-level security, which hides other tenants' rows from the server's role.
  - Rule 7: no email address in a URL.
  - ADR-0004: a user id is unique on the whole server (the primary key). Within v1, changes only add.
  - ADR-0006: every change is recorded, and codes never change meaning.
- **What the libraries do** (OpenIddict 7.10.1 and EF Core 10.0.16, from their XML docs and OpenIddict's source):
  - `IOpenIddictApplicationManager.UpdateAsync(application, secret)` replaces an application's secret and hashes it. An application has one
    secret.
  - `IOpenIddictTokenManager.RevokeAsync(subject, client, status, type)` revokes the tokens of one subject and application.
  - Deleting an application through OpenIddict's EF Core store also deletes its authorizations and tokens, in one transaction. This change's
    tests check it on 7.10.1 (`Deleting_a_client_deletes_its_grants_and_tokens`). Deleting a scope touches no client's permissions.
  - EF Core 10 has named query filters: a second filter can sit beside the tenant filter on the same entity.
- **The owner chose on 2026-12-14:**
  - deleting a user keeps an anonymized row, which holds the id;
  - clients made or changed through the API never hold admin scopes, and the API leaves clients that hold them alone;
  - `/tenants` for the operators' service clients is part of this slice;
  - the console's matching pages come in the next change.

## Decision

**The admin API gains the rest of section 7: listing, searching, changing and erasing users; the tenant's clients and API scopes under
`admin.clients.manage`; and tenants, for the operators' service clients, under `admin.tenants.manage`. The tenant's own settings and email
templates wait for step 4.**

### Users

| Method and path | Does | Scope |
| --- | --- | --- |
| `POST /users/search` | Lists users, optionally filtered. 200 with `{items, next}` | `admin.users.read` |
| `PATCH /users/{id}` | Changes names, language or email. 200 with the user | `admin.users.manage` |
| `DELETE /users/{id}` | Erases the user. 204 | `admin.users.manage` |

- **Search is a POST** with its terms in the body, since a term is often an email address. It changes nothing.
  - `query` (optional, up to 100 characters): case-insensitive, matched anywhere in the email address, the first name or the last name.
  - `status` (optional): `invited`, `active` or `disabled`.
  - `cursor` (optional): the previous answer's `next`. `limit`: 1 to 200, 50 by default.
  - Oldest first, by id (version 7, so creation order). Without `query` and `status`, it lists every user.
- **`PATCH` follows JSON merge patch (RFC 7396)**, as `application/json` or `application/merge-patch+json`:
  - a member present replaces the value, a member absent leaves it, and an unknown member is refused (`validation_failed`);
  - `firstName`, `lastName` and `language` follow `POST /users`'s rules. `null` clears them;
  - `email` follows `POST /users`'s rules and can't be cleared. Another user's address is 409 `user.email_taken`, with their `userId`.
    The same address in other case changes nothing.
- **A new email address:**
  - the user name follows, as it is the address;
  - the address is unverified, so the user can't sign in until they verify it (Identity requires a confirmed email). The product sends
    a `verify_email` link, or both actions;
  - `SessionService.EndAllAsync` runs with the cause `email_changed`: the stamp rotates, sessions end, grants and tokens are revoked,
    and earlier links stop working (ADR-0003).
- **Erasing a user** keeps their row, which holds the id on the whole server. In this order, each step safe to repeat:
  1. `EndAllAsync` with the cause `deleted`: stamp, sessions, grants, tokens.
  2. Delete the user's OpenIddict tokens and authorizations, external consent included.
  3. In one transaction, through `IUserErasureStore`: delete their action tokens, sessions, and Identity's claims, logins and tokens of
     theirs, so a sign-in racing the erasure leaves nothing. Then wipe the row in one update: email address and user name (and their
     normalized forms), names, phone number, password hash, language, lockout and two-factor state. New security and concurrency
     stamps. Set `deleted_at`, a new nullable column.
  4. Delete the user's OpenIddict tokens and authorizations once more, for one issued during the erasure.
  5. Record `user.deleted`.

  A failure before step 3 leaves the user in place, and a retry finishes the job. After step 3, the user is gone: a retry answers 404.
- **After erasure:**
  - A named query filter on users, `deleted_at IS NULL`, sits beside the tenant filter. Every query answers as if the user doesn't
    exist, Identity's store included. `GET`, `PATCH` and a second `DELETE` answer 404 `user.not_found`, and searches never show the user.
  - Creating a user with that id answers 409 `user.id_taken`: the primary key still holds it.
  - The email address is free for a new account, with a new id.
  - The id, the tenant and the creation time stay on the row: no personal data.
  - Audit events about the user stay for their retention. They hold ids, codes and IP addresses, and no longer lead to a name.
  - Products erase what they keep under the user's `sub`.
- **AuthServer's administrators:** `PATCH` and `DELETE` answer 409 `user.protected`, as ADR-0004's other changes do. Reading them is allowed.

### Clients and API scopes

| Method and path | Does |
| --- | --- |
| `GET /clients`, `GET /clients/{id}` | Lists the tenant's clients (all of them: a tenant has few), reads one |
| `POST /clients` | Creates a client. 201, with its secret, shown this once |
| `PATCH /clients/{id}` | Changes the display name, redirect and post-logout URIs, home URL and API scopes. 200. The type and client id are fixed |
| `DELETE /clients/{id}` | Deletes the client: OpenIddict deletes its authorizations and tokens with it. 204 |
| `POST /clients/{id}/secret` | Replaces the secret. 200 with the new one, shown this once |
| `GET /scopes`, `GET /scopes/{id}` | Lists the tenant's API scopes, reads one |
| `POST /scopes` | Creates an API scope. 201 |
| `PATCH /scopes/{id}` | Changes the display name, description and resources. 200. The name is fixed |
| `DELETE /scopes/{id}` | Deletes an API scope that no client is allowed. 204 |

- **One scope, `admin.clients.manage`,** reads and changes both.
- **Paths use OpenIddict's id** (`id` in answers), not the client id or scope name: those may hold characters that are awkward in a path.
- **Bodies and answers:**
  - A client: `id`, `clientId`, `displayName`, `type` (`public`, `confidential`, `service`, `api`), `redirectUris`,
    `postLogoutRedirectUris`, `homeUri` and `scopes`. Its secret appears only in the answers of `POST /clients` and
    `POST /clients/{id}/secret`, as `clientSecret`.
  - A scope: `id`, `name`, `displayName`, `description` and `resources`.
  - `ClientService`'s and `ScopeService`'s rules apply, as in the console. A list holding `null` is `validation_failed`.
- **Redirect and post-logout URIs** use `https`, `http`, or an app's private-use scheme, which has a dot in it (RFC 8252, section 7.1:
  `com.example.app:/callback`). Anything else is `validation_failed`, in the console too. OpenIddict's `form_post` answer is a page on
  AuthServer's origin that posts to the redirect URI, so a `javascript:` or `data:` URI would run script there. The console accepted those
  before this change. A stored client keeps the URIs it has, but its next change must fix them.
- **Admin scopes stay out of the API's reach:**
  - a client created or changed through the API can't hold an `admin.*` scope (`validation_failed`);
  - a client that holds one is 409 `client.protected` for `PATCH`, `DELETE` and a new secret. The console manages it. Reading it is allowed;
  - the caller holds `admin.clients.manage`, so it can't change or delete itself either;
  - `ClientService` checks both on the client as it reads it for the change, when the admin API calls it (`forAdminApi`). The endpoints
    don't check beforehand, so a console change in between can't slip past;
  - a client's first admin scope, granted in the console, replaces its secret, and the console shows the new one once. A client the API
    created, whose secret the API returned, so never calls the admin API with that secret.
- **A new secret** replaces the old one at once (OpenIddict holds one). The client's own client-credentials tokens (subject its client id)
  are revoked: introspection and the admin API refuse them at once, while an API that validates JWTs on its own accepts them until they
  expire, as for any revoked access token (ADR-0005). Users' tokens stay, and refreshing them needs the new secret. A public client has no
  secret: 409 `client.no_secret`.
- **Deleting a scope** that a client is allowed answers 409 `api_scope.in_use`, with the `clientIds`. The caller removes the scope from
  those clients first. The admin API's scopes aren't API scopes and never appear here.

### Tenants

| Method and path | Does |
| --- | --- |
| `GET /tenants` | Lists tenants, by id, with `cursor` and `limit` as for users. 200 with `{items, next}` |
| `GET /tenants/{id}` | Reads a tenant |
| `POST /tenants` | Creates a tenant and invites its first administrator. 201 |
| `PATCH /tenants/{id}` | Changes the display name, sign-up mode and status (`active`, `suspended`). 200 |

- **`admin.tenants.manage`, in the operators' tenant only.** `ClientService` refuses it to clients of any other tenant, and its policy
  also requires the operators' tenant. A client elsewhere can't hold it, so it gets 403 `insufficient_scope`.
- **A tenant:** `id`, `slug`, `displayName`, `signUp` (`open`, `closed`), `status`, `createdAt` and `issuer`.
- **Creating** takes `slug`, `displayName`, `signUp` and `administrator` (`email`, `firstName`, `lastName`, `language`). The administrator
  is checked before the tenant exists. Then the tenant is created, and the administrator is created in it and sent an invitation link,
  through one service that the console's page also uses. A taken slug is 409 `tenant.slug_taken`.
- **The operators' tenant** can't be suspended or opened to sign-up (`validation_failed`). Tenants aren't deleted.
- **Audit:**
  - `tenant.created` and `tenant.updated` are recorded in the operators' tenant, with the client as actor.
  - In the new tenant, the first administrator's `user.created` and `user.link_issued` name a new actor type, `operator_client`, with
    the client id. They have no IP address, as for operators (ADR-0006).

### For every endpoint

- **New problem codes:**
  - `client.not_found`, `client.id_taken`, `client.protected`, `client.no_secret`;
  - `api_scope.not_found`, `api_scope.name_taken`, `api_scope.in_use`;
  - `tenant.not_found`, `tenant.slug_taken`.
- **Every answer** carries `Cache-Control: no-store`: answers hold secrets and personal data.
- **`AdminScopes.All`** gains `admin.clients.manage` and `admin.tenants.manage`. The console offers the second in the operators' tenant
  only.
- **Audit events gain** (extending ADR-0006's catalog):

  | Action | Actor | Subject | Recorded when |
  | --- | --- | --- | --- |
  | `user.updated` | an administrator or a client | the user | `data`: `fields`, the names of the members that changed (`email first_name`), never their values |
  | `user.deleted` | an administrator or a client | the user | The user is erased |
  | `client.deleted` | an administrator or a client | the client | |
  | `client.secret_rotated` | an administrator or a client | the client | |
  | `api_scope.deleted` | an administrator or a client | the API scope | |

  - New causes for `user.sessions_ended`: `email_changed` and `deleted`.
  - A new actor type: `operator_client`, a service client of the operators' tenant acting in another tenant.
  - `client.*` and `api_scope.*` events can now have a client as actor.
- **Later:** `GET/PATCH /tenant` (the caller's tenant: settings, branding, languages) and the email templates come with step 4, where those
  settings are decided. `admin.tenant.manage` comes with them.

## Consequences

### Positive

- **Products' back ends can do what section 7 lists** for users, clients, API scopes and tenants, without the console.
- **Erasure removes a person's data, and their id never returns.** No new table, and row-level security stays as it is.
- **A leaked `admin.clients.manage` secret can't create admin credentials** or touch a client that has them, so it can't escalate into
  users or audit events.
- **A rotated secret stops its tokens at once** wherever revocation is checked: introspection and the admin API.
- **Operators can automate tenant provisioning,** and the console and the API create tenants the same way.
- **Search terms stay out of URLs and logs.**

### Negative / costs

- **An erased user leaves a row,** with the id, the tenant and two dates.
- **A query that must see erased users** has to ignore the named filter by name. None does today.
- **A changed email address locks the user out** until they verify it.
- **`admin.clients.manage` is still strong:**
  - it can delete or change every client without admin scopes, the product's own sign-in client included, which stops its users
    signing in;
  - it can add a redirect URI to a sign-in client.

  That is what the scope is for, and audit events record each change. A tenant grants it to back ends it trusts with its clients.
- **`admin.users.manage` can take over an account** that isn't an administrator's: change its email address to one the caller controls,
  then send a `set_password` link there. Keycloak's admin API allows the same. The scope is meant to manage the tenant's users, and
  `user.updated` (with `email` in its `fields`) and `user.link_issued` record both steps. Telling the old address about the change waits for
  the email templates (step 4).
- **A redirect URI with another scheme,** such as `myapp:/callback`, is now refused: the app registers a scheme with a dot.
- **Search matches anywhere in a field,** which scans the tenant's users. Fine for thousands; a trigram index later if tenants grow larger.
- **An erased user's audit events keep their IP addresses** until the retention sweep (step 5).
- **A tenant whose invitation fails** after it was created has no administrator, and a retry gets `tenant.slug_taken`. The console has the
  same gap today.
- **`admin.tenants.manage` creates tenants and their administrators.** Its secret is as sensitive as an operator's password.

### Follow-ups

- [ ] The console's matching pages (next change): edit, delete, disable and enable users; delete clients and rotate secrets; delete scopes.
- [ ] `/tenant`, its settings and the email templates (step 4).
- [ ] Email the old address when an administrator or a client changes a user's email address (step 4, with the templates).
- [ ] Re-inviting a tenant's first administrator from the operators' tenant.
- [ ] A trigram index for user search, when a tenant needs it.
- [ ] The contract suite covers these endpoints.
- [ ] Rate limiting on the admin API (step 5).

## Alternatives considered

| Option | Why not |
| --- | --- |
| `GET /users?search=…`, as Keycloak does | The term is often an email address, which would reach URLs and every log that keeps them (rule 7). |
| Delete the row, and keep deleted ids in a table of their own | Row-level security hides other tenants' rows from the server's role, so an id would stay taken only in its own tenant, not server-wide as ADR-0004 decided. A table outside row-level security breaks rule 5. |
| No delete in v1, disable only | Keeps the personal data of people who left. The owner chose erasure. |
| `PUT` with full replacement | Every caller must read before writing and send every field. A member added within v1 would be cleared by callers that don't know it, against "changes only add". |
| Two secrets valid during a rotation | OpenIddict holds one secret per application. Two would need secret storage and checking of our own (rule 2). |
| Deleting a scope removes it from its clients | It changes clients the caller didn't name. The 409 makes the caller do it on purpose. |
| A caller may grant admin scopes it holds | A leaked secret could copy itself into new clients that outlive its rotation. The owner chose no admin scopes through the API. |
| No limit on admin scopes | `admin.clients.manage` would then be full administration of the tenant. |
| Tenants later | The owner chose to include them. Without them, provisioning a customer needs a person at the console. |
| Paths by client id and scope name | Client ids and scope names may hold `/` and other characters that are awkward in a path. |
