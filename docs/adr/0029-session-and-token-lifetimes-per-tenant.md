# ADR-0029: Session and token lifetimes per tenant

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** Project owner
- **Related:** amends [ADR-0002](0002-server-side-sessions.md) (server-side sessions: how a session ends by itself);
  [ADR-0004](0004-admin-api-and-service-clients.md) (service clients), [ADR-0005](0005-token-revocation-and-introspection.md)
  (revocation and introspection), [ADR-0016](0016-localization-branding-and-email-templates.md) (tenant settings),
  [vision](../vision.md) (choice M1; "Per-tenant settings")

## Context

- **It's the last of the per-tenant settings.** The vision lists "languages, password and MFA policy, session and token lifetimes".
  The others are built. ADR-0002 also left two follow-ups: lifetimes per tenant, and an absolute session lifetime.
- **Today lifetimes are the server's, for every tenant:**

  | Setting | Default | What it limits |
  | --- | --- | --- |
  | `SessionLifetime` | 8 hours | How long a session lasts unused |
  | `AccessTokenLifetime` | 1 hour | An access token, users' and service clients' alike |
  | `RefreshTokenLifetime` | 14 days | How long a refresh token lasts unused: each use gives a new one with a new 14 days |

- **Nothing makes anyone sign in again.** A session used at least every 8 hours never ends, nor does an app that refreshes at least
  every 14 days. A tenant that must have its users prove who they are every day, or every month, can't say so.
- **OpenIddict 7.10.1, read in its source:**
  - A lifetime set on the principal at sign-in (`SetAccessTokenLifetime`, `SetRefreshTokenLifetime`) wins over the client's own
    setting, which wins over the server's option.
  - A refresh token carries every claim of the sign-in, `auth_time` included, and its own creation date.
  - Its options have no maximum for a chain of refresh tokens. Either each new one gets the full lifetime, or, with
    `DisableSlidingRefreshTokenExpiration`, each keeps the first one's end.
- **ASP.NET Core 10.0.16, read in its source:** the cookie's own expiry is written at sign-in. A renewal keeps the same length, so a
  cookie never learns of a new setting. An expired cookie is refused before the session's row is looked at.

### What others do

Read on 2026-12-27. Keycloak's defaults come from its source.

| Source | Sessions | Tokens |
| --- | --- | --- |
| [Keycloak](https://github.com/keycloak/keycloak/blob/main/docs/guides/server-admin/partials/managing-sessions/timeouts.adoc), per realm | 30 minutes unused, 10 hours at most. Optional longer values with "Remember me". The end is computed from the realm's settings of the moment | Access 5 minutes, never past the session's maximum. Offline access: 30 days unused, and a maximum that is off by default (60 days once on) |
| Auth0, per tenant ([sessions](https://auth0.com/docs/manage-users/sessions/session-lifetime-limits), [refresh tokens](https://auth0.com/docs/secure/tokens/refresh-tokens/configure-refresh-token-expiration)) | Unused and absolute limits. At most 100 and 365 days on enterprise plans | Refresh, per app: unused (30 days by default) and maximum, each at most a year. The first can't exceed the second |
| [Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity-platform/configurable-token-lifetimes) | No longer set by token policies: a "sign-in frequency" in Conditional Access instead | Access: 10 minutes to a day. Refresh: 90 days unused, no maximum |
| [NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b/aal) | A definite overall limit is required. It should be at most 30 days (AAL1) or 24 hours (AAL2), and at AAL2 at most an hour unused | Says that tokens may outlive the session, and sets no limit |

## Decision

Each tenant can set five lifetimes, within fixed bounds. What it doesn't set follows the server's configuration. Sessions and
refresh tokens each get a maximum counted from the sign-in, and every limit is checked against the settings of the moment.

### The five lifetimes

| Lifetime | Admin API member | Server setting | Default | Bounds |
| --- | --- | --- | --- | --- |
| Session, unused | `sessionIdleSeconds` | `SessionLifetime` | 8 hours | 5 minutes to 30 days |
| Session, at most | `sessionMaxSeconds` | `SessionMaxLifetime` (new) | **24 hours** | 5 minutes to 30 days |
| Access token | `accessTokenSeconds` | `AccessTokenLifetime` | 1 hour | 5 minutes to 24 hours |
| Refresh token, unused | `refreshTokenIdleSeconds` | `RefreshTokenLifetime` | 14 days | 5 minutes to 90 days |
| Refresh token, at most | `refreshTokenMaxSeconds` | `RefreshTokenMaxLifetime` (new) | **90 days** | 5 minutes to 365 days |

- **The two maximums always exist.** There is no "never": the longest is the bound.
- **They must fit together:** session unused ≤ session at most ≤ refresh at most; access token ≤ refresh unused ≤ refresh at most.
  - A change that breaks this is refused, checking the values in effect, the server's included.
  - The server checks its own settings the same way, bounds included, and doesn't start when they're wrong.
  - If the server's settings change later and no longer fit a tenant's own, the shorter value counts for both.
- **Whole minutes.** The API speaks seconds, as `lifetimeSeconds` does, in multiples of 60.

### Sessions

- **A session ends at the earlier of** its last use plus the unused limit, and its sign-in plus the maximum. Using it moves the first
  only.
- **The end is computed, not stored.** `sessions.expires_at` goes. The check on each request, the lists, the counts and the clearing
  of a user's old sessions all use `last_seen_at`, `created_at` and the tenant's limits of the moment.
- **So a change counts at once for open sessions,** both ways. A shorter limit ends, at its next request, a session that is past it,
  even one nobody has used since the change. A session found past its limits has its row deleted, so a later, longer limit can't
  bring it back.
- **The row alone decides.** The cookie's own expiry becomes a fixed 30 days, the highest bound, and no longer slides: a cookie
  without a live row is worth nothing (ADR-0002). "Keep me signed in" still only says whether the browser keeps the cookie once it's
  closed.
- The admin API still answers `expiresAt` for a session, now computed.

### Tokens

- **The token endpoint sets the lifetimes** on each principal it signs in: for a code, a refresh token and client credentials. It's the
  one place that issues access and refresh tokens. OpenIddict writes and checks the expiry.
- **The refresh maximum counts from `auth_time`,** when the user last signed in, not from when the app got its first token. So it
  reads as one promise: no app keeps a user signed in for longer than this without them signing in again.
  - A new refresh token lasts the shorter of the unused limit and what's left of the maximum.
  - An access token issued to a user never outlives the maximum either.
  - Past it, the answer is `invalid_grant`: the app sends the user to sign in.
- **A shorter limit counts for refresh tokens already issued.** On each use, the endpoint compares the token's creation date and
  `auth_time` with the limits of the moment, on top of the expiry OpenIddict checks. A longer one counts from the next refresh.
- **Access tokens already issued keep their expiry.**
- **Service clients' tokens** last the tenant's access token lifetime.
- **Ending a session at its maximum doesn't end refresh tokens:** they're offline access (ADR-0002). The refresh maximum is the limit
  for those, and the console says so next to the session's.

### Who sets them

- **The tenant's administrators,** as with its other settings: the console's Tenant page, and `GET`/`PATCH /tenant`
  (`admin.tenant.manage`).
  - In the API, `null` means the server's setting. A patch with `null` goes back to it.
  - In the console, each is a number and a unit (minutes, hours or days). Empty means the server's, whose value is shown beside it.
- **The event** stays `tenant.settings_changed`. Its `fields` name what changed: `session_idle`, `session_max`, `access_token`,
  `refresh_token_idle`, `refresh_token_max`. For each, `data` also has the new value in seconds, or `default`: an auditor must be able to
  tell when a limit was loosened.
- **Data:** five nullable columns on `tenants`.

### Regression tests

- Two tenants with different limits: each one's sessions and tokens follow its own.
- A session in constant use ends at its maximum. An unused one ends at its unused limit.
- A shortened limit refuses, at its next request, an open session past it, and one unused since before the change. A session refused
  this way stays ended when the limit is made longer.
- A tenant whose session limit is longer than the server's keeps its sessions that long, cookie included.
- A chain of refresh tokens ends at its maximum after the sign-in, whatever its use. Its last access token ends there too.
- A shortened refresh limit refuses a token issued before the change.
- A service client's token has the tenant's lifetime.
- Values out of bounds, or that don't fit together, are refused by the API, the console and the server's start, and change nothing.
- `null` goes back to the server's value.

The contract suite checks the five members of the admin API and the `expires_in` of a token.

## Consequences

### Positive

- Each customer gets its own rules (M1), and "users sign in again at least every N" becomes a setting that apps can't get around.
- A stolen session cookie or refresh token has a definite end, even when the thief keeps using it.
- Shortening a limit works at once, for sessions nobody touches too.
- No new query: the tenant is already read on each request, and the tokens carry the dates.

### Negative / costs

- **Two defaults change behavior.** After an upgrade, a session ends 24 hours after its sign-in, and an app's refresh tokens 90 days after
  it. There is no production yet.
- **A session can end while someone is working.** An app that holds its own session or a refresh token isn't touched; the next visit to
  AuthServer asks to sign in.
- **An access token still can't be recalled** from an API that validates it alone. A tenant that sets 24 hours gives a revoked user up
  to a day there. The console's hint says so.
- **A tenant's administrator can loosen a limit** as far as the bounds, whatever the server's defaults.
- **A computed end has no index.** Sessions are read by id or by user, so nothing needs one today. The sweep of expired sessions
  (a follow-up of ADR-0002) runs tenant by tenant anyway, with that tenant's limits.
- **A browser may keep a dead cookie** for up to 30 days, until it's sent again and deleted.

### Follow-ups

- Limits per client (the vision's "lifetime overrides"). The token endpoint, which sets the lifetimes, is where they'd go.
- Longer session limits with "Keep me signed in", as Keycloak has.
- A ceiling set by the operator for every tenant, if one needs to be lower than the bounds.
- The sweep of expired sessions (ADR-0002).
- Lifetimes in the seed file, with the tenant's other settings (ADR-0021's follow-up).
- The lifetimes of emailed links stay the server's: no tenant has needed its own yet.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Only the unused limits and the access token per tenant, with no maximum | Less to build, but a session or an app in use would still never ask anyone to sign in again, which is what a security policy usually asks for |
| Keep `expires_at`, and let a change count from a session's next use | No migration, but a session left open under a 30-day limit would still open the door weeks after the limit became an hour |
| Keep `expires_at`, and rewrite the tenant's sessions when a setting changes | A request already under way could write the old end back, and a change to the server's own settings would rewrite nothing |
| Each tenant's lifetimes in its OpenIddict options, with its signing keys (ADR-0001) | Those are built once per process: every instance would have to be told to rebuild them. They have no maximum for a refresh chain either |
| `DisableSlidingRefreshTokenExpiration`, so the first token's end is the maximum | One value for both limits: an app unused for a week would keep its access as long as one used daily |
| Count the refresh maximum from the app's first token, as Auth0's | An app opened late in a session would get the whole maximum again. The promise would then be the session's maximum plus the refresh one |
| End refresh tokens with the session, as Keycloak's online tokens | ADR-0002 decided otherwise: `offline_access` is access while the user isn't signed in |
| Operators set each tenant's lifetimes | Languages, MFA and password length already belong to the tenant's administrators. The fixed bounds keep a mistake small |
