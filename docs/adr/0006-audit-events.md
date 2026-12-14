# ADR-0006: Audit events

- **Status:** Accepted (2026-12-14)
- **Date:** 2026-12-14
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) sections 5 and 6 and roadmap step 3; [ADR-0001](0001-tenancy-model.md) (tenancy),
  [ADR-0002](0002-server-side-sessions.md) (sessions), [ADR-0003](0003-stored-action-tokens.md) (links),
  [ADR-0004](0004-admin-api-and-service-clients.md) (admin API), [ADR-0005](0005-token-revocation-and-introspection.md) (revocation)

## Context

- **Nothing records who did what.** Today the only trace is the server's logs, which the host app owns. They are configured per
  deployment, not per tenant, and they hold ids only (CLAUDE.md, rule 7). A tenant administrator can't see failed sign-ins on their
  users, a lockout, who disabled a user, or which service client created one.
- **Some facts exist only here.** A product sees the sign-ins that reach it. It never sees a failed password, a lockout, a link used,
  or a change made through the console or the admin API. Products may keep their own audit logs of what happens inside them.
  AuthServer records what happens inside it.
- **Earlier decisions expect it:**
  - the vision's data model has "Audit event: time, actor (user or client), action, subject, outcome, IP address; own table,
    append-only", for step 3, and its offering lists "audit events for sign-ins, failures, account and admin changes";
  - ADR-0003's follow-ups ask for an event for each use of a link;
  - ADR-0004's follow-ups ask for events for admin calls and links used, and its Context relies on them to record what a
    service client did.
- **What already exists to build on:**
  - each sign-in goes through `AuthServerSignInManager`, each session through `SessionService`, each link through `ActionTokenService`;
  - the console and the admin API call the same Core services (`UserAdminService`, `ClientService`, `ScopeService`, `TenantService`);
  - the protocol's own decisions are in our endpoints (`AuthorizationEndpoint`) and handlers (`RevokeRefreshTokenGrant`);
  - the library already registers `IHttpContextAccessor`, and the host app's forwarded-headers settings decide the client's IP address.
- **Constraints:**
  - Tenant isolation (ADR-0001): a table of its own needs `tenant_id`, the query filter and row-level security.
  - The server's database role owns its tables (deploy/postgres/init). It isn't a superuser and doesn't bypass row-level security.
  - Personal data kept to what the purpose needs. Rule 7 keeps secrets and email addresses out of logs, and the same holds here.
- **The owner chose on 2026-12-14:**
  - an append-only table, over a hash chain (as some audit logs use) or a plain table;
  - one year of retention by default;
  - nothing typed is recorded when a sign-in names an unknown email;
  - for tokens, sign-ins to apps, revocations and ended grants only, not each token issued or refreshed.

## Decision

**Each tenant keeps an append-only table of audit events, written by Core at each security or administration action, and read by
its administrators through the admin API and the console.**

### The table

- `auth.audit_events`, tenant-owned (`ITenantOwned`, query filter, `EnableTenantRls`), with:

  | Column | Holds |
  | --- | --- |
  | `id` | A version 7 UUID: unique and in time order to the millisecond, so it's also the paging key |
  | `tenant_id` | The tenant |
  | `occurred_at` | When, from `TimeProvider` |
  | `action` | A stable dotted code, `subject.past_tense` (`user.signed_in`). The catalog below lists them |
  | `outcome` | `success` or `failure` |
  | `reason` | For a failure, a stable code (`wrong_password`); otherwise empty |
  | `actor_type`, `actor_id` | Who did it: `user` and a user id, `client` and a client id, `operator` and a user id of the operators' tenant, `anonymous`, or `system` |
  | `subject_type`, `subject_id` | What it was done to: `user`, `client`, `api_scope` or `tenant`, and its id. Empty when unknown |
  | `client_id` | The app involved, when there is one: the app a user signed in to, the client a link returns to |
  | `ip_address` | The request's client address (`inet`), when there is a request |
  | `data` | A small JSON object of non-personal values the action documents: scopes, a link's actions, a count |

- Indexes: by tenant and id (the newest events, paging), and by tenant, subject and id (one user's events).
- **Append-only:** a trigger refuses every `UPDATE` and `DELETE` of a row, and a statement trigger refuses `TRUNCATE`. Step 5's
  retention sweep adds the one way to delete: rows older than the retention, in the sweep's own transaction. Tenants aren't deleted,
  so no cascade reaches the table.

### What is never in an event

- No email address, name, password, token, code, secret, cookie or security stamp, as in logs (rule 7). People are named by id.
- Nothing a person typed. A sign-in with an email that matches no account records `user.sign_in_failed`, reason `unknown_account`,
  with no subject, the time and the IP address. People sometimes type their password in the email field, and the address may be
  someone who isn't a user.
- Changed values: an update records that a client, a scope or a tenant changed, not its old and new settings. Only codes that
  say what it now is are kept: a client's type, a tenant's status (`suspended` says more than "updated").
- The IP address is personal data. It's kept for the retention period, like the rest of the event, and there's no user agent.

### The v1 catalog

| Action | Actor | Subject | Recorded when |
| --- | --- | --- | --- |
| `user.signed_in` | the user | the user | A password is accepted and a session opens. `data`: `session_id`, `amr` (the methods) |
| `user.sign_in_failed` | `anonymous` | the user, or none | A sign-in is refused. Reasons: `unknown_account` (no subject), `wrong_password`, `locked_out`, `email_unconfirmed`, `disabled` |
| `user.locked_out` | `anonymous` | the user | The failed password that locks the account. Attempts while it's locked record `sign_in_failed`, reason `locked_out` |
| `user.signed_out` | the user | the user | One session ends: the sign-out page or the end-session endpoint. `data`: `session_id` |
| `user.sessions_ended` | the user, an administrator, or a client | the user | All sessions end. `data`: `count`, and `cause`: `user` (sign out everywhere), `administrator` (the console or the admin API), `password_set`, `disabled` |
| `user.registered` | the user | the user | Self sign-up creates an account |
| `user.created` | an administrator, an operator, a client, or `system` | the user | The console's invitation, a new tenant's first administrator, the admin API, the bootstrap administrator. Not whether the user is one of AuthServer's administrators: that flag never leaves the server (ADR-0004) |
| `user.disabled`, `user.enabled` | an administrator or a client | the user | Only when it changes something |
| `user.link_issued` | an administrator, an operator, a client, or the user | the user | A link is issued, to be emailed. `data`: `purpose` (`email_verification`, `invitation`, `password_reset`), `actions`. `client_id`: the client to return to |
| `user.email_verified` | the user | the user | A link verifies the email address (only when it wasn't) |
| `user.password_set` | the user | the user | A link sets the password |
| `authorization.granted` | the user | the user | A client gets a code for the user: a sign-in to an app. `client_id`: the app. `data`: `scopes`, `session_id` |
| `authorization.revoked` | a client | the user | A client revokes a refresh token, which ends that sign-in's grant (ADR-0005). `client_id`: the client |
| `token.revoked` | a client | the user, or the client | A client revokes an access token: a user's, or its own from client credentials. `client_id`: the client |
| `client.created`, `client.updated` | an administrator | the client | `data`: `type` |
| `api_scope.created`, `api_scope.updated` | an administrator | the API scope | |
| `tenant.created`, `tenant.updated` | an operator, as a user of the operators' tenant | the tenant | Recorded in the operators' tenant. `tenant.updated` `data`: `status` |

- **Not recorded:** each token issued or refreshed (OpenIddict's token table holds them); reads, through the console or the
  admin API; a link that matches nothing. A product's backend may read often, and a lookup is already limited to callers with
  `admin.users.read`.
- A new action is added to this table, with its code, in the change that adds it. Codes never change meaning once released.

### Who, and from where

- A scoped `IAuditContext`, implemented by the ASP.NET Core layer (`HttpAuditContext`) from the current request, gives the actor
  and the IP address. Only AuthServer's own identities count: the admin API's service client, or a session of the current tenant
  (its `authserver_tenant` claim). A host app's own sign-in, or a session of another tenant, is `anonymous`:
  - the console: the signed-in administrator;
  - the admin API: the calling service client;
  - the authorization endpoint: the user whose session is signed in;
  - the revocation endpoint: the client, once OpenIddict has validated it as the token's presenter (`AuditRevocation`);
  - account pages: `anonymous` until a sign-in or a link names the user.
- The service names the actor (`AuditService.Identify`) when the request had no signed-in caller but the action identifies one:
  a password accepted names its user, a link names its user, registration names the new user.
- A refused sign-in is `anonymous`, whoever the browser is signed in as: nobody proved who they are. The event says so itself
  (`AuditRecord.Actor`). Its subject is the account the email named, if there is one.
- The operators' tenant pages act in a new tenant when they invite its first administrator. Those events, in the new tenant,
  name the operator as `operator`: they aren't one of its users. They have no IP address: the operator's address is the
  operators' business, not the new tenant's. The operators' own `tenant.created` event keeps it.
- Work outside a request (start-up, the bootstrap administrator) is `system`, with no IP address.
- The IP address is `HttpContext.Connection.RemoteIpAddress`. Behind a proxy, the host app configures forwarded headers (README);
  AuthServer doesn't.

### Writing

- Core's `AuditService.RecordAsync` writes the event at once, after the action succeeds or when it fails, and before the answer
  that reports it: a sign-in's event before its cookie, a sign-in to an app before its code, a revocation before its answer.
  The store is an `IAuditStore` in Core, implemented in `AuthServer.EntityFrameworkCore`, as sessions are.
- Where a failed write would leave a security action half done, the action finishes first: a password set ends the user's
  sessions before its event is written.
- `TenantService` changes tenants only with the operators' tenant as the current tenant, where their events go. It checks this
  before changing anything.
- **A failed write fails the request.** The action may already be done (Identity and OpenIddict save on their own), but it doesn't
  go unrecorded silently: the error reaches the host app's error handling and logs.
- Synchronous, with no queue: one insert per action, on the request that does it.

### Reading

- **Admin API:** `GET /api/admin/v1/audit-events`, newest first, with keyset paging (`cursor`, the previous page's `next`) and
  optional filters by user (`userId`, the subject), action (`action`, one of the catalog's codes) and time (`since`, ISO 8601).
  `limit` is 1 to 200, 50 by default. A malformed value is a `validation_failed` problem. A new scope, `admin.audit.read`, with its
  policy (ADR-0004's pattern); `admin.users.manage` doesn't include it. The answer is `{ items, next }`, each item with `id`,
  `occurredAt`, `action`, `outcome`, `reason`, `actor` and `subject` (each a `type` and an `id`), `clientId`, `ipAddress` and
  `data`: ids, never names or email addresses.
- **Console:** an "Audit" page for the tenant's administrators, from the Administration page and each user's row: newest first,
  filtered by user, paged. It shows the tenant's users by email address and links to them by id, so no address goes into a URL.
- Each tenant sees only its own events. Operators see the operators' tenant's events, which include their tenant changes.

### Retention

- One year by default, as a setting, enforced by step 5's sweep with the other sweeps. Until then events are kept. The setting
  comes with the sweep, so no setting does nothing in the meantime.

## Consequences

### Positive

- **Tenant administrators can answer "who did what":** failed sign-ins and lockouts on their users, who disabled a user, which
  service client created one, which apps a user signed in to.
- **One record for both surfaces.** The console and the admin API call the same Core services, so they record the same events.
- **Generic.** The catalog describes an identity provider's actions, not a product's. A product keeps its own audit log of its
  own actions, keyed by `sub`.
- **Bugs can't rewrite history:** the database refuses updates and deletes, whatever the code does.
- **No new dependency.** One table, one Core service, a trigger in a migration.

### Negative / costs

- **The append-only guard isn't tamper-proof.** The server's role owns the table and could drop the trigger; someone with database
  administrator rights can do anything. A separate migrations role (ADR-0001's follow-up) would take that ownership away.
  Nothing proves that no event was removed, as a hash chain would.
- **One more write per action,** a sign-in included. A brute-force attack writes a row per attempt, until rate limiting (step 5).
- **A failed write fails the request**, possibly after the action is done: an administrator may see an error for a change that
  happened. The audit store's availability is the database's, so this only happens when the database is failing anyway.
- **Not every admin call is recorded,** unlike ADR-0004's follow-up wording: reads aren't.
- **Events show who administers the tenant.** The administrator flag is in no event, but console changes name their actor,
  and only administrators use the console. A service client with `admin.audit.read` can tell them apart, as ADR-0004 accepted
  for the 409 on a change to an administrator. A tenant grants that scope to a client it trusts with its audit trail.
- **A revocation whose event fails answers an error after it happened.** The client's retry gets 200 and records nothing.
- **Rolling the migration back drops the table,** with its events, like any table's migration.
- **Order within a millisecond isn't kept.** Version 7 UUIDs from .NET are ordered by millisecond, then random: two events of
  one request can list in either order. Paging is still exact (each id has its place). `occurred_at` has the microseconds.
- **IP addresses are kept for a year.** A deployment that must keep less lowers the setting once it exists (step 5).
- **Events tell failures apart; the sign-in page still doesn't.** An administrator sees `unknown_account` or `wrong_password`, while
  users keep getting the same answer for every failure (rule 6). An `unknown_account` event names no address, so it reveals nothing
  about who has an account.

### Follow-ups

- [ ] Step 5: the retention setting (one year by default) and its sweep, tenant by tenant, through the trigger's sweep exception.
- [ ] Sending events out: an export or a stream for a security information and event management system (later).
- [ ] A user's own view of their recent sign-ins on the account page (later).
- [ ] New actions as features land: MFA (step 5), upstream sign-ins (step 6), SCIM (step 7), the rest of the admin API.
- [ ] The contract suite reads the audit events of the admin calls it makes.

## Alternatives considered

| Option | Why not |
| --- | --- |
| A hash chain per tenant (each event holds the previous one's hash), as some audit logs use | The owner chose append-only. Writes would be serialized per tenant, a contention point during sign-in bursts, and retention would have to re-anchor the chain. |
| A plain table, append-only by convention | Nothing stops a bug or a hand-written query from changing history. The trigger costs one migration. |
| Logs only, with structured entries a SIEM can collect | Logs belong to the host app, are configured per deployment, and aren't readable per tenant: a tenant administrator can't see their own events. |
| Record the email typed in a failed sign-in, as Keycloak does | The owner chose not to. It stores addresses of people who aren't users, and sometimes a password typed in the wrong field. |
| A keyed hash of the typed email | Lets administrators correlate attempts on one address, but adds a key to manage. The IP address and time already show an attack. |
| Record every token issued, refreshed or exchanged | The owner chose sign-ins to apps. Many rows per user per day, and OpenIddict's token table already holds each token while it lives. |
| Write through an asynchronous queue or an outbox | More moving parts for one insert per action. A queue could also lose events the request believed recorded. |
| A separate database or schema with its own role, for audit only | Stronger isolation from the server's own role, but another database to run and back up, in every deployment, and it breaks the single connection an embedding app gives. A separate migrations role gets most of the benefit. |
| Record changed values (before and after) for clients and scopes | Settings can include URIs and names that don't belong in a year-long record, and the current state is in the console. The event says that something changed, not how. |
