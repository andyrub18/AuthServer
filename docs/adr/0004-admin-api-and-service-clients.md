# ADR-0004: The admin API: service clients, client credentials, and tokens validated by the tenant's own server

- **Status:** Accepted (2026-12-14)
- **Date:** 2026-12-14
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) sections 4 and 7, roadmap step 3; [ADR-0001](0001-tenancy-model.md) (tenancy),
  [ADR-0002](0002-server-side-sessions.md) (sessions), [ADR-0003](0003-stored-action-tokens.md) (action tokens)

## Context

- **Products' back ends manage their users in AuthServer.** The first consumer's port needs to:
  - create a user, or find them by email;
  - send the set-up email;
  - enable or disable the user;
  - end their sessions.

  The vision's admin API v1 (section 7, *Proposed*) lists these and more. The owner chose on 2026-12-14 to build this first slice:
  - service clients;
  - the API's foundation;
  - the users endpoints above;
  - invitations, from the console too;
  - a new tenant's first administrator.
- **Who calls it is a machine,** not a person. OAuth's answer is the client credentials grant, and OpenIddict 7 implements it.
- **Tokens are per tenant (ADR-0001).** Each tenant signs with its own keys, and its issuer is taken from the request. OpenIddict gives the
  server per-tenant options through our `IOpenIddictServerFactory`.
- **OpenIddict's validation package can't follow the tenant.** OpenIddict.Validation.ServerIntegration copies the server's issuer and signing
  credentials into the validation options once, in an `IPostConfigureOptions`. Checked in the 7.10.1 assembly (6.1.1 is the same), so it
  sees one set of keys, not the tenant's.
- **Identity only** ([CLAUDE.md](../../CLAUDE.md), rule 3). Apps get no roles or permissions to authorize with. But the admin API is AuthServer's own surface, and
  what may call it is AuthServer's business.
- **Embeddable** (CLAUDE.md, rule 4). The host app owns the JSON options that minimal APIs and `Results.Problem` use. An app's
  naming policy must not change the API's contract.
- **ADR-0003's follow-ups** include:
  - invitations and resets, with their `set_password` action;
  - the client to return to;
  - voiding every link of a disabled user;
  - building links from a configured public origin before password resets exist.

## Decision

**Products' back ends call a versioned JSON API at `/t/<tenant>/api/admin/v1` as service clients of that tenant. They present access tokens
from the client credentials grant, carrying registered admin scopes and the admin API's own audience. The server validates them with
OpenIddict's own token validation, run with the tenant's options.**

### Service clients

- **A new client type, `Service`.** It is a machine with a secret, shown once and stored hashed by OpenIddict.
- **Its permissions:**
  - the token endpoint;
  - the client credentials grant;
  - its scopes.

  It has no redirect, post-logout or home URL, and never signs a user in.
- **Its tokens:**
  - `sub` is the client id (RFC 9068). No client id may be a GUID, since users' ids are: a service's subject never equals a user's, as
    RFC 9068 section 5 requires of servers that use the client id as the subject.
  - The scopes it asked for.
  - The audiences of its API scopes, plus `authserver-admin` when an admin scope is granted.
  - No ID token (`openid` is refused) and no refresh token.
- **Only service clients may hold admin scopes.** `ClientService` refuses them to the other types. The authorization endpoint refuses them
  in any request, even if a client's permissions were edited by hand.

### Scopes and audience

- **Scopes:** `admin.users.read` and `admin.users.manage`. Manage includes read, as an operation that can change a user can also look at them.
- **Registered with OpenIddict as built-in scopes.** The prefix `admin.` and the audience `authserver-admin` are reserved: an API scope can't
  take that name, nor name that audience as its resource.
- **The other scopes of section 7** (`admin.clients.manage`, `admin.tenant.manage`, `admin.tenants.manage`) come with their endpoints.

### Validating the token

- **A named authentication scheme, `AuthServer.AdminApi`.** It reads only the `Authorization: Bearer` header: never a cookie, a query string or
  a form. Since no cookie authenticates the API, it needs no antiforgery.
- **OpenIddict validates the token.** The handler dispatches OpenIddict's `ValidateTokenContext` on the request's own server transaction, which
  OpenIddict's ASP.NET Core handler made through our tenant factory. The context asks for an access token whose audience is
  `authserver-admin`. OpenIddict then checks:
  - the signature, with the tenant's keys;
  - the issuer, from the request;
  - the lifetime and the audience;
  - the token's entry in the store. A revoked token, or a deleted client's, stops working.
- **One policy per scope,** naming the scheme.
- **Failures:**
  - 401 with `WWW-Authenticate: Bearer` and a problem.
  - 403 `insufficient_scope`.
  - 404 outside a tenant, as for every server path (ADR-0001).
- **The host app's routes stay its own.** A matcher policy keeps the server's endpoints and the app's routes apart, on every route:
  - outside a tenant it drops the server's endpoints (`/connect`, `/api/admin`) and pages (`/Auth`), so an embedding app's own
    `/api/admin/…` keeps working. The error page stays, for the host's exception handler;
  - inside a tenant it drops every route of the app's, catch-alls and fallbacks included: under `/t/{slug}` only the server's endpoints,
    pages and static assets answer;
  - routing's own 405 for a wrong method stays, in a tenant or not.

### The contract

- **JSON with the API's own serializer options:**
  - camelCase names;
  - enums as lower snake_case strings;
  - unknown members refused, so a typo isn't dropped silently;
  - required members enforced.
- **Failures are RFC 9457 problems** with a stable `code`. `detail` is for people and may change. The codes:
  - `validation_failed`, with `errors`;
  - `unauthorized` and `insufficient_scope`;
  - `user.not_found`;
  - `user.email_taken`, with the existing `userId`;
  - `user.id_taken`;
  - `user.disabled`;
  - `user.protected`;
  - `unsupported_media_type`.
- **No email address in a URL** (CLAUDE.md, rule 7): lookups by email are POSTs with the address in the body.
- **The version is in the path.** Within v1, changes only add.
- **Lists are wrapped:** `{"items": […]}`, so paging can be added without breaking callers.

| Method and path | Does | Scope |
| --- | --- | --- |
| `POST /users` | Creates a user without a password: email, names, language, optional id (imports). 201 with `Location` | manage |
| `GET /users/{id}` | Reads a user | read |
| `POST /users/lookup` | Finds a user by exact email, given in the body: `{"email": …}` | read |
| `POST /users/{id}/disable`, `/enable` | Disables or enables a user. 204 | manage |
| `GET /users/{id}/sessions` | Lists the user's live sessions | read |
| `POST /users/{id}/sessions/end` | Ends them all and rotates the stamp (ADR-0002). 204 | manage |
| `POST /users/{id}/action-email` | Sends a link: `verify_email`, `set_password`, or both (an invitation), with a client to return to and a lifetime. 204 | manage |

### Users

- **Language:** a new nullable `language` column holds a BCP 47 tag. Step 4 uses it for pages and emails.
- **Status is derived, never stored.** In order:
  - `disabled` when `disabled_at` is set;
  - else `invited` while the user has no password;
  - else `active`.
- **Ids:** a given id is unique on the whole server, not only in the tenant: it's the primary key, and a `sub` is never shared. One taken in
  another tenant gets the same 409 `user.id_taken`, without saying where. The database's unique keys decide, so two requests at once can't
  both create a user: the store turns the violation into Identity's duplicate error.
- **AuthServer's administrator flag isn't in the API,** in either direction: no request sets it and no response holds it.
- **The API doesn't change AuthServer's administrators.** Disabling, enabling, ending sessions and sending links answer 409 `user.protected`
  for them; reading them is allowed. A leaked service secret can't lock the console's administrators out, nor reset their passwords. The
  console manages them.
  - A call that changes nothing (enabling an active user) answers 204 for everyone.
  - The refusal does tell a caller with `admin.users.manage` that a user is an administrator, but only for a call that would have
    changed an ordinary user: disabling them, ending their sessions or emailing them. Accepted: such a caller can do all of that to any
    ordinary user anyway, and the audit events will record it.
- **Disabling a user:**
  - sets `disabled_at`;
  - refuses sign-in, in `AuthServerSignInManager.CanSignInAsync`, so every path refuses them, refresh tokens included;
  - ends their sessions and rotates the stamp, which voids their links (ADR-0003);
  - revokes their tokens in OpenIddict's store.

  A disabled user gets the common sign-in answer.
- **Enabling a user** clears `disabled_at`. Nothing that disabling ended comes back.

### Invitations and resets (extending ADR-0003)

- **Two new purposes:**

  | Purpose | Actions | Default lifetime |
  | --- | --- | --- |
  | `Invitation` | `verify_email`, `set_password` | 7 days (`InvitationLifetime`) |
  | `PasswordReset` | `set_password` | 1 hour (`PasswordResetLifetime`) |

  A caller may choose a link's lifetime, up to 30 days.
- **Setting the password:** the page asks for it, and Identity's password validators check it before the link is used. A refused password
  leaves the link working. Identity's password hasher hashes it, and the hash and a new stamp are saved in one update, so a failure leaves
  the old password, never none. Then the user's sessions end (ADR-0002). The user isn't signed in: they sign in through their app.
- **The way back:** a link may name a client and one of its exact redirect URIs, or else use the client's home URL (a new client setting).
  The URL must be `http` or `https`. It's checked when the link is sent, and again when the page offers it, so an address removed from the
  client in between isn't offered.
- **Links to disabled users:** none are sent (409 `user.disabled`), and a disabled user's links don't open.
- **Where links point:** emailed links are built from `AuthServer:PublicOrigin`, required outside Development and checked when the host
  starts. That closes ADR-0003's follow-up. Without it, a service client that forged the `Host` header would get a token whose issuer
  follows that host, and could then have the server email a user a working reset link to the client's own site.
- **Accounts registered by someone else:** in a tenant with open sign-up, anyone can register an address before its owner, with a password
  of their own. A product that finds such an unverified account sends both actions, not `verify_email` alone: setting the password
  replaces the one chosen before the address was verified.

### The console

- **Invite user:** a tenant administrator invites a user, and may make them an administrator of the tenant.
- **A new tenant's first administrator:** an operator creating a tenant names its first administrator, who is invited into that tenant.
- **The client pages** offer the `Service` type, the home URL, and the admin scopes.

## Consequences

### Positive

- **A product's back end manages its users with standard OAuth.** Any language with an HTTP client can call the API. It has no AuthServer
  library to depend on.
- **Token validation stays OpenIddict's:** the same checks as for every other token, including revocation through the token store, with no JWT
  code of ours.
- **The tenant boundary holds by construction.** Another tenant's token fails on three counts:
  - its signature (other keys);
  - its issuer (another `/t/<slug>`);
  - its token entry (another tenant's row, filtered out by the query filter and row-level security).
- **The contract doesn't move with the host app's JSON settings.**
- **One page and one table still serve every emailed link** (ADR-0003).

### Negative / costs

- **The handler depends on OpenIddict's ASP.NET Core transaction feature and its `ValidateTokenContext` event.** Both are public, but an
  OpenIddict upgrade must re-check them. The admin API's tests fail if they change.
- **A service client's token is a bearer secret for its lifetime** (the access token lifetime, 1 hour by default). Revoking it needs the
  revocation endpoint, which comes later in step 3.
- **`sub` is the client id for service tokens.** An API that accepts both tells a service's token by `sub` being equal to `client_id`, or by
  `sub` not being a GUID. Client ids that are GUIDs are refused, including for existing clients when they're next edited.
- **Unknown JSON members are refused.** A caller written for a later v1 that adds a member fails against an older server.
- **Every deployment outside Development sets `PublicOrigin`,** or the server doesn't start. The issuer still follows the request's host
  (ADR-0001), so `AllowedHosts` should still be set.
- **A product's back end can't reset an administrator's password or disable them.** It asks a person to use the console.
- **The console's invite makes users through the same path,** so it can't yet set a user's language or resend an invitation.

### Follow-ups

- [ ] The rest of section 7:
  - list and search, PATCH and DELETE users. Deleting keeps the user's id taken, so that a given id never brings back a deleted user's `sub`;
  - clients, scopes, the tenant, and tenants from the system tenant;
  - keyset paging.
- [ ] Token revocation (RFC 7009) and introspection (RFC 7662) for service clients.
- [ ] Audit events for each admin call and each link used (step 3).
- [ ] The contract test suite that consumers run against a real server (step 3's exit test).
- [ ] List and search take their terms in a way that keeps email addresses out of URLs.
- [ ] The console: disable and enable a user, resend an invitation, and show a user's language.
- [ ] Rotating a service client's secret (`POST /clients/{id}/secret`).
- [ ] Rate limiting on the admin API and the token endpoint (step 5).

## Alternatives considered

| Option | Why not |
| --- | --- |
| OpenIddict.Validation with ServerIntegration | It copies one issuer and one set of signing keys at startup, so it can't validate any tenant's tokens (checked in 7.10.1) |
| OpenIddict.Validation pointed at each tenant's discovery document, or at introspection | A network round trip from the server to itself on each call, and one validation configuration per tenant |
| Validating the JWT ourselves with `JsonWebTokenHandler` and the tenant's keys | Token validation of our own, against CLAUDE.md's rule 2. It would also miss what OpenIddict checks beyond the signature, such as revocation through the token store |
| API keys: static secrets stored per tenant | A second kind of credential with its own storage, rotation and leak story, while OpenIddict already authenticates clients and issues short-lived tokens |
| Users' tokens with an administrator role (acting on a user's behalf) | Identity only: no roles in tokens, and AuthServer's administrator flag is in no token, userinfo answer or admin API body. A product's back end acts as itself |
| One admin API outside the tenants, with the tenant in the body or a claim | ADR-0001: the tenant comes only from the URL |
| The host app's JSON options, minimal APIs' body binding, and `Results.Problem` | An embedding app's naming policy or converters would change the contract |
| A scope per operation (`admin.users.create`, `admin.users.disable`, and so on) | Finer than any consumer needs today. Read and manage match Keycloak's `view-users` and `manage-users` roles. Finer scopes can be added later without breaking these |
| Storing the user's status in a column | A second source of truth beside the password hash and `disabled_at`, which could disagree |
