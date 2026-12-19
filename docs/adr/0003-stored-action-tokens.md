# ADR-0003: Emailed links carry a stored, single-use action token

- **Status:** Accepted (2026-12-14), amended by [ADR-0019](0019-registration-sets-the-password-through-its-link.md)
- **Date:** 2026-12-14
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) choice M5 (decided on 2026-12-14), roadmap step 3; [ADR-0001](0001-tenancy-model.md) (tenancy)

## Context

- **Email confirmation uses Identity's token providers today.** The token is Data Protection-protected and stateless, and it carries
  the user's security stamp. It shares one lifetime with every other Identity token (1 day). It can be used again until it expires.
  It can't be revoked one at a time, only all together by rotating the security stamp. And nothing records that it was used.
- **More links are coming in step 3:** invitations (one link verifies the email and sets the password), and password resets. An invitation
  must void the earlier ones. Disabling a user must void all their links at once. Each use should be audited.
- **The owner decided on 2026-12-14** that these links carry stored action tokens (M5).
- **Link scanners:** mail filters (Outlook Safe Links and the like) open the links in incoming mail. A link that acts on a GET would be used
  up by the scanner before the person clicks.

## Decision

**Each emailed link carries a random secret whose SHA-256 hash is stored in `auth.action_tokens`, with the user, the purpose, the actions to
perform, an expiry and the time it was used. The link opens a page, and a POST from that page uses the token, once.**

- **The secret:** 32 bytes from `RandomNumberGenerator`, base64url-encoded in the link. Only its SHA-256 hash is stored. Plain SHA-256 is
  enough: the secret has 256 bits of entropy, so there's nothing to slow down as there is for a password.
- **The row:**
  - Columns: id, tenant, user, purpose (`EmailVerification` for now; `Invitation` and `PasswordReset` with their features), the actions in
    order (`verify_email` for now; `set_password` later), the hash, the user's security stamp when the link was sent, created at,
    expires at, and used at.
  - It's tenant-owned (ADR-0001), and deleted with its user. The hash is unique within the tenant.
- **Issuing a link:**
  - Deletes the user's earlier unused links for the same purpose: the newest link is the only one that works.
  - Deletes the user's spent links (used or expired).
  - Sets the expiry from the purpose's lifetime. `EmailVerificationLifetime` defaults to 1 day.
- **Using a link** (`/t/<tenant>/Auth/Account/Action?token=…`):
  - **GET** shows what the link does, and a button. It changes nothing.
  - **POST** marks the token used with one conditional update (unused and unexpired), then performs its actions. Two clicks at once can't
    both succeed.
  - A link works only while the user's security stamp is the one it was sent under. Identity changes the stamp on a password or email
    change, and "sign out everywhere" rotates it, so each of these voids the user's pending links, as Identity's own tokens did. The row
    doesn't need to copy the email address.
  - Every failure gets the same answer: an unknown, used, expired, revoked or malformed token, or one from another tenant.
  - The page sends `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, so the token doesn't leak through the page's own requests.
- **Identity's token providers are removed** (`AddDefaultTokenProviders`). No code path can issue a stateless link by mistake.
  Authenticator providers come back with MFA (step 5).

## Consequences

### Positive

- **Links are single-use, expire per purpose, and can be voided** one purpose or one user at a time. A database dump yields hashes,
  not working links.
- **A link scanner can't use a link up.**
- **One page and one table serve every emailed link.** Invitations and resets add a purpose and an action, not a mechanism.

### Negative / costs

- **The secret is in the link's URL,** which is how emailed links work. It can show in a browser's history, and in server request logs
  logged at Information level. The default log level for ASP.NET Core here is Warning. The token is single-use and short-lived.
- **Rows remain until the user's next link** deletes the spent ones. A sweep comes with the session sweep (ADR-0002).
- **Using a link takes two steps** (open, then confirm) instead of one.
- **Signing out everywhere voids pending links too,** since it rotates the stamp. The user asks for a new one.
- **Links sent before this change stop working.** There's no production yet.

### Follow-ups

- [ ] Invitations and password resets (step 3): their purposes, the `set_password` action, and "forgot password".
- [ ] Resending the confirmation email from the sign-in page, for an expired link.
- [ ] When email changes arrive (self-service or admin), they go through `UserManager.SetEmailAsync` (or another call that changes the
  stamp): that is what voids the links sent to the old address.
- [ ] Before password resets: build links from a configured public origin, not the request's `Host` header. A forged host on
  "forgot password" would otherwise send a working reset link to an attacker's site.
- [ ] "The client to return to" (vision) once an invitation needs it.
- [ ] Audit events for each use (step 3), and voiding every link of a disabled user.
- [ ] A periodic sweep of spent tokens, tenant by tenant.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Identity's Data Protection tokens, as today | One lifetime for all links, reusable until expiry, and revocable only by rotating the security stamp, which also signs the user out everywhere. The owner chose stored tokens (M5) |
| Storing the secret itself | A database dump would hand out working links |
| Hashing the secret with a password hash (PBKDF2, Argon2) | Slow hashing protects low-entropy secrets. A 256-bit random secret can't be guessed, and a slow hash would only cost every link click |
| Acting on GET | Mail scanners open links before people do, and would use up single-use tokens |
| Keeping Identity's token providers alongside | Two ways to make a link, one of them weaker, invites mistakes. MFA brings back the authenticator provider it needs |
