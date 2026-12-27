# ADR-0002: Sessions are rows, checked on every request

- **Status:** Accepted (2026-12-14), amended by [ADR-0029](0029-session-and-token-lifetimes-per-tenant.md)
- **Date:** 2026-12-14
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) choice M4 (decided on 2026-12-14), roadmap step 3; [ADR-0001](0001-tenancy-model.md) (tenancy)

## Context

- **Today a session is only a cookie.** It's encrypted with Data Protection and carries the user's claims. The server can't list a user's
  sessions or end one. Signing out deletes the cookie in that browser, but a copy of it keeps working until it expires (8 hours, sliding).
  A password change or "sign out everywhere" rotates the security stamp. Identity's `SecurityStampValidator` then rejects the cookie, but only
  at its next check, every 30 minutes by default.
- **The owner decided on 2026-12-14** that sessions live on the server (M4). That makes several things possible:
  - ending a session at once;
  - listing a user's sessions;
  - the `sid` claim;
  - later, back-channel logout.
- **Identity, checked in ASP.NET Core 10:**
  - Every successful sign-in goes through `SignInManager.SignInWithClaimsAsync`, which is virtual. A password sign-in adds `amr=pwd`.
  - `SignOutAsync` is virtual too.
  - `SecurityStampValidator` replaces the cookie's principal with a fresh one, dropping every claim it doesn't regenerate, unless
    `SecurityStampValidatorOptions.OnRefreshingPrincipal` copies it.
  - When the stamp changed, `SecurityStampValidator` signs out through `SignInManager.SignOutAsync` from inside the cookie's validation,
    then out of `Identity.TwoFactorRememberMe`. The server doesn't register that scheme (`AddIdentityCore`), so this throws. A host app
    that does register it would have its own cookie signed out.
  - `SignInManager.RefreshSignInAsync` also goes through `SignInWithClaimsAsync`.
- **Refresh tokens are offline already.** OpenIddict issues them only when `offline_access` is granted. OpenID Connect defines that
  scope as access while the user isn't signed in.

## Decision

**A session is a row in `auth.sessions`, named by the `sid` claim of the session cookie. Every request that authenticates the cookie checks the
row, so ending a session on the server ends it everywhere at once.**

- **The row:**
  - Columns: id (UUID v7, the `sid`), tenant, user, created at (the sign-in time, `auth_time`), last seen, expires at, and the
    authentication methods (`amr`).
  - It's tenant-owned (ADR-0001: query filter, row-level security), and deleted with its user.
- **Sign-in** (`AuthServerSignInManager.SignInWithClaimsAsync`):
  - Ends the browser's current session, if any.
  - Deletes the user's expired sessions.
  - Adds the new row, and puts its id (`sid`) and `auth_time` into the cookie.
  - The security stamp check's `OnRefreshingPrincipal` copies `sid`, `amr` and `auth_time` into the refreshed principal.
- **Every request:**
  - The cookie's validation finds the row by `sid`. It checks that the row belongs to the cookie's user and hasn't expired.
  - Otherwise it rejects the cookie and deletes it, before the security stamp check (which stays as a second layer).
  - **The security stamp check** is `SessionStampValidator`, a subclass of Identity's validator. It keeps Identity's interval and principal
    refresh. When the stamp changed, it deletes the session's row and the server's cookie, and touches no other scheme. It's resolved by
    its own type, with `SecurityStampValidatorOptions` named after the session scheme, so a host app's Identity setup stays its own.
  - For the same reason `AuthServerSignInManager` is registered directly, not through Identity's `AddSignInManager`, which also
    registers its stamp validators unconditionally, and its sign-out deletes the server's cookie only. Identity's base `SignOutAsync`
    would also sign out of `Identity.External` and `Identity.TwoFactorUserId`.
  - A live session slides: its expiry moves to now plus `SessionLifetime`, written at most once a minute.
- **Ending sessions:**
  - **Signing out** (the logout page, and `/connect/logout`) deletes the browser's row.
  - **"Sign out everywhere"** (the account page) and **"End sessions"** (an administrator, on the Users page) delete all the user's rows.
    They rotate the security stamp first, then delete the rows, so refresh tokens issued before stop working and a sign-in landing in
    between doesn't survive.
  - **A single sign-out leaves refresh tokens alone:** they are offline by definition.
- **`sid` in tokens:** the authorization endpoint copies the session's `sid` into the token principal. Its destination is the ID token only.
  Access tokens don't need it.

## Consequences

### Positive

- **A stolen cookie dies when its owner signs out,** and an administrator can cut a user off at once, without waiting for the
  30-minute stamp check.
- **Users see their sessions** and can end them all.
- **`sid` is in ID tokens:** back-channel and front-channel logout can build on it later.
- **One rule for ending everything:** `SessionService.EndAllAsync` deletes the sessions and rotates the stamp. Callers can't do one
  without the other.

### Negative / costs

- **One database read per authenticated request,** plus a write a minute per active session.
- **Expired rows are deleted only when their user signs in again.** A user who never comes back leaves rows behind until a sweep exists.
- **Cookies issued before this change carry no `sid`.** Their users must sign in once more. There's no production yet.
- **Rows store no device details** (IP address, browser). The session list shows times only.
- **No cap on sessions per user.** Someone who has a password can script sign-ins and add rows, 8 hours each, until rate limiting
  arrives (step 5).

### Follow-ups

- [ ] A periodic sweep of expired sessions across tenants. Under row-level security it must run tenant by tenant. OpenIddict's token pruning
  has the same constraint.
- [ ] An absolute session lifetime next to the sliding one (Keycloak's "SSO Session Max"), and per-tenant lifetimes (vision: tenant settings).
- [ ] Device details in the session list, once their personal-data cost is weighed.
- [ ] A cap on live sessions per user (keep the newest N), or rate limiting on sign-in (step 5).
- [ ] Back-channel logout (vision: later).
- [ ] The admin API (step 3): list and end a user's sessions.
- [ ] Before anything calls `SignInManager.RefreshSignInAsync` (a password change that keeps the current browser signed in, say):
  override it to reissue the cookie in the same session. As it stands it would open a new session and reset `auth_time`.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Cookie-only sessions, ended through the security stamp | What the server does today. A copied cookie survives sign-out, and a stamp change takes up to 30 minutes to bite. The owner chose server-side sessions (M4) |
| A shorter security stamp interval (say 1 minute) instead of rows | Still no session list, no single-session sign-out, no `sid`. It also costs a user lookup and a cookie rewrite every minute anyway |
| ASP.NET Core's `ITicketStore` (the whole ticket stored server-side, the cookie holding only a key) | Serialized tickets are opaque, which makes listing sessions or querying them by user awkward. The ticket format is tied to Data Protection, and the stored claims would duplicate the user's data |
| Ending refresh tokens with every single sign-out (sessions own their tokens, as Keycloak's online sessions do) | Every refresh token here comes from `offline_access`, which OpenID Connect defines as surviving sign-out. "Sign out everywhere" and an administrator's "End sessions" do revoke them, through the stamp |
