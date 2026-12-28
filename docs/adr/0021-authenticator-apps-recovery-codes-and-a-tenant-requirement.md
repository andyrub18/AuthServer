# ADR-0021: Authenticator apps, recovery codes and a tenant's requirement

- **Status:** Accepted, amended by [ADR-0022](0022-one-attempt-counted-at-a-time.md), [ADR-0026](0026-passkeys.md),
  [ADR-0028](0028-requiring-a-second-factor-for-one-user.md) and [ADR-0030](0030-upstream-openid-connect-per-tenant.md)
- **Date:** 2026-12-19
- **Deciders:** Project owner
- **Related:** [ADR-0001](0001-tenancy-model.md) (tenant-owned tables, keys protected with Data Protection),
  [ADR-0002](0002-server-side-sessions.md) (sessions and their `amr`), [ADR-0004](0004-admin-api-and-service-clients.md) and
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (the admin API, erasure), [ADR-0006](0006-audit-events.md) (events),
  [ADR-0011](0011-administrator-takeover-safeguards.md) and [ADR-0012](0012-password-to-invite-an-administrator.md) (a password asked
  again), [ADR-0014](0014-self-service-account-pages.md) (account pages), [ADR-0016](0016-localization-branding-and-email-templates.md)
  (a tenant's own settings, languages), [vision](../vision.md) (step 5)

## Context

- **Step 5's first part.** The roadmap's step 5 is "MFA and hardening: TOTP, recovery codes, passkeys, MFA policy, password policy,
  rate limiting". Its exit test: "A tenant that requires MFA can't be entered without it". The offering lists "MFA: TOTP with recovery
  codes, passkeys; required per tenant or per user", and the domain model puts the TOTP key and recovery codes in Identity's
  `user_tokens` and an MFA policy in a tenant's sign-in settings. This ADR covers authenticator apps (TOTP), recovery codes and a
  tenant's requirement. Passkeys, the password policy and rate limiting get their own ADRs.
- **Today a password is the only factor.** The sign-in page is the only place a session opens: the pages behind emailed links set a
  password or confirm an address, and open none. A session records `amr=pwd` (ADR-0002), and `ClaimDestinations` sends `amr` to no
  token. The authorization endpoint ignores `acr_values`. Lockout is Identity's default: 5 failures lock the account for 5 minutes,
  counted at sign-in and when a password is asked again.
- **What Identity 10 offers, and where it doesn't fit.** Checked in the 10.0.16 packages' XML docs, and in the source of the
  `release/10.0` branch of dotnet/aspnetcore (`AuthenticatorTokenProvider`, `UserManager`, `UserStoreBase`, `SignInManager`,
  `IdentityUserContext`), on 2026-12-19:
  - `AuthenticatorTokenProvider` checks RFC 6238 codes (6 digits, 30 seconds) against the key `UserManager.GetAuthenticatorKeyAsync`
    returns. It accepts two steps before and after the current one, so five codes at once, reads `DateTimeOffset.UtcNow`, and keeps no
    record of codes it accepted. It is the only call it makes to `UserManager`, and both are virtual.
  - `UserStoreBase` keeps the key and the recovery codes in `user_tokens` in plain text (provider `[AspNetUserStore]`, names
    `AuthenticatorKey` and `RecoveryCodes`, codes joined by `;`), and redeems a code by plain string comparison. Those store methods
    are all virtual. `StoreOptions.ProtectPersonalData` encrypts every property marked as protected personal data, user names and
    email addresses included, and needs a lookup protector: all or nothing.
  - `SignInManager.PasswordSignInAsync`, for a user with two-factor on, signs in `IdentityConstants.TwoFactorUserIdScheme` when that
    scheme is registered, and otherwise keeps the user for the current request only. It skips the second step for a browser that
    `TwoFactorRememberMeScheme` remembers. The second step (`TwoFactorAuthenticatorSignInAsync`, `TwoFactorRecoveryCodeSignInAsync`,
    `GetTwoFactorAuthenticationUserAsync`, all virtual) reads that scheme through a private helper. A host app that calls `AddIdentity`
    registers both schemes, so AuthServer's sign-in would write and read the host's cookies. Identity 10's passkey methods keep their
    state in the same scheme.
  - A wrong authenticator code counts toward lockout; a wrong recovery code doesn't ("codes are expected to be random"). A right
    password doesn't reset the failure count while two-factor is on. Success adds `amr=mfa` only.
  - Recovery codes come from `CreateTwoFactorRecoveryCode`: `XXXXX-XXXXX` from 26 symbols, about 47 bits.
    `ResetAuthenticatorKeyAsync` and `SetTwoFactorEnabledAsync` change the security stamp.
  - Token providers are registered in `IdentityOptions.Tokens.ProviderMap`, one per app. The default name, `Authenticator`, is also the
    one a host app's `AddDefaultTokenProviders` uses. AuthServer registers no token provider today (ADR-0003).
- **Keys at rest.** Data Protection already protects the tenants' signing keys, under a purpose that names the tenant (ADR-0001). The
  host configures it; the standalone server keeps the key ring in the database, encrypted with a certificate in production.
- **Enrolment needs a QR code.** Authenticator apps scan an `otpauth://` URI. AuthServer's pages run no script. Encoding a QR code
  (Reed-Solomon, masks, versions) is not a short helper.
- **What apps want to know.** OpenID Connect defines `amr` as an ID token claim, and RFC 8176 its values (`pwd`, `otp`, `mfa`). A
  product that wants to know how its user signed in reads it there.

## Decision

Users can add an authenticator app, checked by Identity's own TOTP provider, with ten recovery codes; a tenant can require it; and
sign-in asks for a code in a step of AuthServer's own, held in a named cookie, before any session opens, so sessions and ID tokens
say which methods a sign-in used.

### What a user can do

- **The account page gains "Two-step sign-in"** (under `SignedInPolicy`): set up an authenticator, replace it, see how many recovery
  codes are left, get new ones, and remove it unless the tenant requires one.
- **Setting up.** The page makes a key with Identity's `GenerateNewAuthenticatorKey` and shows it as a QR code and as text in groups
  of four. The URI is `otpauth://totp/{tenant}:{email}?secret={key}&issuer={tenant}&digits=6&period=30`, where `{tenant}` is the
  tenant's display name. The QR code is an SVG drawn on the server and put in the page: no script, and no request carries the key
  or the URI. Between the page and its form's answer, the key travels in a hidden field protected with Data Protection for that
  user and for 10 minutes. Nothing is stored until a code from the new key is confirmed. Then the key is stored, two-factor is
  turned on, and ten recovery codes are shown, once. The stamp changes: the user's other sessions end and this browser stays signed
  in (`RefreshSignInAsync` and `SessionService.EndOthersAsync`, as for a password change in ADR-0014).
- **Checking a key that isn't stored yet.** Identity's provider checks a code against what `UserManager.GetAuthenticatorKeyAsync`
  returns. For a new key, AuthServer gives the provider a `UserManager` whose store returns that key. A spike confirms this before
  anything else is built. If it doesn't hold, a first setup stores the key before confirming it, with two-factor off until then, as
  Identity's templates do, and replacing becomes removing and then setting up. AuthServer writes no TOTP code of its own either way.
- **Replacing** goes through the same setup. The old key, and the recovery codes, keep working until a code from the new key is
  confirmed.
- **Recovery codes:** ten, from Identity's `CreateTwoFactorRecoveryCode`. Each works once. Getting new ones replaces them all. They
  are typed ignoring case, spaces and the hyphen.
- **Asked again.** Setting up, replacing, getting new codes and removing ask for the password, and for a code once the user has an
  authenticator (see "Asked again" below). Removing is refused while the tenant requires a second factor: the page offers to replace
  the authenticator instead.

### Where the secrets live

- **In Identity's `user_tokens`**, which is already tenant-owned with row-level security (ADR-0001), through `AuthServerUserStore`,
  which overrides the store's authenticator key and recovery code methods:
  - **The key** is protected with Data Protection under a purpose that names the tenant's id and the user's id, as the signing keys
    are. It is never stored in plain text, and a value copied to another user's row can't be read.
  - **Recovery codes** are each hashed with Identity's `IPasswordHasher<User>`. Redeeming one checks it against each hash and
    removes the match. The user row's concurrency stamp makes the second of two redemptions sent at once fail. They are hashed, not
    encrypted, so they still work if the Data Protection key ring is lost: they are the way back in then.
  - **Next to them**, under AuthServer's own provider name: the last code accepted and when (protected too), and the number of wrong
    authenticator codes since the last right one.
- **Erasure** already deletes a user's `user_tokens` (ADR-0007).
- **The provider** is Identity's `AuthenticatorTokenProvider<User>`, registered under AuthServer's own name
  (`AuthServer.Authenticator`), not Identity's default, so a host app's Identity keeps its own.
- **Migration:** `tenants` gains `mfa`, `optional` by default. `users.two_factor_enabled` and `user_tokens` exist already.

### Signing in

- **The password step is unchanged**, with the same answers. Then, if the user has an authenticator, or the tenant requires one, no
  session opens yet.
- **A cookie of AuthServer's own holds the step between.** `AuthServerSignInManager` overrides `SignInOrTwoFactorAsync` to sign in a
  named scheme, `AuthServerDefaults.TwoFactorScheme` (`AuthServer.TwoFactor`), never Identity's. Its cookie, `.AuthServer.TwoFactor`,
  goes under the tenant's path like the session cookie: HttpOnly, Secure, SameSite Lax, 5 minutes from the password, not sliding,
  never persistent. It holds the user's id, the tenant's id, the security stamp, "keep me signed in" and `pwd`.
  `IsTwoFactorClientRememberedAsync` answers false: no browser is remembered. `GetTwoFactorAuthenticationUserAsync`,
  `TwoFactorAuthenticatorSignInAsync` and `TwoFactorRecoveryCodeSignInAsync` are overridden to read this cookie. AuthServer never
  reads or writes an Identity scheme. Only the two pages below accept this cookie.
- **The cookie is checked like a session.** Its tenant must be the URL's, its stamp the user's current one, and the user still
  allowed to sign in (`CanSignInAsync`). Otherwise the browser goes back to the sign-in page.
- **The code page** (`Account/LoginCode`) takes a code from the authenticator or a recovery code, told apart by their shape. A wrong,
  reused or malformed code gets one answer. A locked account gets the sign-in page's locked-out text.
- **Wrong codes of both kinds count toward lockout** (`AccessFailedAsync`), recovery codes too, unlike Identity. The failure count is
  reset only once the second step succeeds.
- **A code is accepted once.** The same code is refused for 5 minutes after it was accepted, since RFC 6238 (section 5.2) forbids
  accepting a code twice and Identity doesn't check.
- **At most 100 wrong authenticator codes in a row**, the ceiling NIST SP 800-63B sets on consecutive failures. After that,
  authenticator codes are refused until a recovery code is used or an administrator removes the authenticator, and the page says
  to use a recovery code.
- **Setting up at sign-in.** When the tenant requires a second factor and the user has none, the password leads to
  `Account/LoginSetup`, under the same cookie: the setup above. Once a code is confirmed, the recovery codes are shown, then the
  session opens.
- **The session opens as today** (`SignInWithClaimsAsync`, ADR-0002), with `amr`:

  | Second step | `amr` |
  | --- | --- |
  | A code from the authenticator, or setting it up at sign-in | `pwd`, `otp`, `mfa` |
  | A recovery code | `pwd`, `mfa` |

- **Every way to open a session goes through this step.** Today only the sign-in page opens one. A future page that opens a session
  (passkeys, an upstream provider) checks the requirement too.

### The requirement

- **A tenant setting, `mfa`:** `optional` (the default) or `required`. It is one of the tenant's own settings (ADR-0016): the
  console's tenant settings page, and `/tenant` under `admin.tenant.manage`. A change records `tenant.settings_changed` with the field
  `mfa`.
- **While it is `required`:**
  - Sign-in opens no session without a second factor, after setting one up if the user has none.
  - The session cookie's validation, next to its tenant check, refuses a session whose `amr` lacks `mfa`, and ends it. Sessions
    opened before the switch end at their next request.
  - The token endpoint refuses a refresh token whose sign-in's `amr` lacks `mfa` (`invalid_grant`), next to its stamp check.
  - The authorization endpoint follows from the session check: `prompt=none` gets `login_required`.
- **Back to `optional`** ends nothing.
- **No requirement per user yet** (follow-ups).

### Tokens

- **`amr` goes into the ID token only** (`ClaimDestinations`, the narrowest destination), with the session's values, from the
  authorization endpoint. Refreshed tokens keep the sign-in's `amr`. It goes into no access token and no userinfo answer.
- **`acr` and `acr_values` stay unhandled.** They are voluntary in OpenID Connect (follow-ups).
- **`prompt=login` and `max_age`** ask for both steps again, as a new sign-in does.

### Administrators

- **The console's user page** gains "Remove two-step sign-in". It deletes the key, the codes and the counters, and turns two-factor
  off. The stamp changes, so the user's sessions and refresh tokens end. On another administrator it asks for the acting
  administrator's password (and code), as ADR-0011's actions do, since it lowers their protection. Administrators remove their own on
  their account page.
- **The admin API:**
  - users gain `mfaEnabled` (a boolean);
  - `POST /users/{id}/mfa/reset` (`admin.users.manage`) removes a user's authenticator and recovery codes: `204`, also when there was
    none; `user.protected` for an administrator; `user.not_found`;
  - `/tenant` gains `mfa` (`optional` or `required`).

  The contract suite checks these members and answers.
- **Someone who lost both their phone and their codes** asks an administrator, who removes the authenticator. The user then signs in
  with their password, and sets up a new one if the tenant requires it.

### Asked again

- `CurrentPassword.CheckAsync` (the account pages, ADR-0014) and `AdministratorPassword.ConfirmAsync` (the console, ADR-0011 and
  ADR-0012) also take a code from the authenticator, or a recovery code, when the user has an authenticator. The same rules apply:
  lockout, a code accepted once, the ceiling. A wrong code records `user.reauthentication_failed`, reason `wrong_code`. This answers
  ADR-0011's follow-up: a password filled in by a browser's password manager on an unlocked computer is no longer enough.

### Audit

New codes in ADR-0006's catalog:

| Code | Actor | Subject | When |
| --- | --- | --- | --- |
| `user.mfa_enabled` | the user | the user | A code from a new authenticator is confirmed, on the account page or at sign-in. `data`: `replaced` (`true`, `false`) |
| `user.mfa_removed` | the user, an administrator or a client | the user | The authenticator and recovery codes are removed |
| `user.recovery_codes_generated` | the user | the user | New recovery codes replace the old ones, apart from setup |
| `user.recovery_code_used` | the user | the user | A recovery code is accepted, at sign-in or when asked again. `data`: `remaining` |

Existing codes gain values, nothing else:

- `user.sign_in_failed` and `user.reauthentication_failed`: reasons `wrong_code` (wrong or reused) and `codes_blocked` (past the
  ceiling).
- `user.signed_in`: `amr` gains `otp` and `mfa`.
- `user.locked_out`: also the wrong code that locks the account.
- `user.sessions_ended`: `cause` gains `mfa_enabled` (the other sessions), `mfa_removed` and `mfa_required` (a session refused by
  the requirement).
- `tenant.settings_changed`: `fields` gains `mfa`.

### Pages, texts and the package

- **The new user pages speak `en`, `fr` and `ht`** (ADR-0016). The console stays English. No email in this ADR (follow-ups).
- **The QR code comes from `Net.Codecrete.QrCodeGenerator` 3.2.1**, in `AuthServer.AspNetCore` only. It is MIT-licensed, has no
  dependencies in its `net6.0` and `netstandard2.0` builds, ports Project Nayuki's QR Code generator, and writes SVG. Checked on
  nuget.org on 2026-12-19.
- **Nothing secret in logs:** no key, URI, code or recovery code, in logs, exceptions, events or URLs.

### Regression tests

- After a right password, a user with an authenticator has no session. The two-factor cookie alone opens no console, account page or
  authorization.
- A wrong code and a reused code get the same answer. Wrong codes of both kinds lock the account. Past 100 wrong codes, the
  authenticator's codes are refused and a recovery code still works.
- The two-factor cookie is refused in another tenant, after a password change, and after 5 minutes.
- A recovery code works once, even when sent twice at once.
- The exit test: in a tenant that requires a second factor, a user without one sets it up before any session opens, and a session
  or a refresh token from before the switch is refused. `prompt=none` gets `login_required`.
- The ID token carries `amr`, validated through JWKS. No access token or userinfo answer does.
- `user_tokens` holds no key in plain text, and no recovery code in plain text.
- A server with Identity's two-factor schemes registered still keeps the step in AuthServer's cookie.
- An administrator's removal ends the user's sessions and refresh tokens. On another administrator it asks for the password. The
  admin API answers `user.protected` for an administrator and shows `mfaEnabled`.
- With an authenticator, a password asked again also needs a code.
- No key, URI or code appears in `factory.Logs`.

## Consequences

### Positive

- A tenant that requires a second factor can't be entered without it: not by signing in, by an older session or by an older
  refresh token.
- TOTP, hashing and encryption stay Identity's and Data Protection's. No Identity scheme of the host app's is touched.
- Products can see how their user signed in, from the ID token's `amr`.
- Recovery codes outlive a lost key ring.
- A password asked again is no longer enough on its own for an account with an authenticator.

### Negative / costs

- **Losing the Data Protection key ring loses every authenticator**, as it loses the signing keys (ADR-0001). Recovery codes still
  work, and administrators can remove authenticators. The README says so.
- **Identity accepts five codes at a time** (90 seconds either side) and can't be narrowed without a TOTP check of our own. With 5
  tries per 5-minute lockout, someone who has the password has about a 0.7% chance a day of guessing a code. The ceiling of 100
  wrong codes caps it at about 0.05% in all. Limits per account come with the rate limiting ADR.
- **Setting up at sign-in trusts the password once.** In a tenant that requires a second factor, whoever knows a user's password
  before the user sets up an authenticator can set up their own. The user then can't sign in, and an administrator removes it.
  Keycloak's "configure OTP" step has the same gap.
- **The code page tells someone who has the password that it's right.** Every two-step sign-in does. Lockout still counts the
  password guesses.
- **Turning the requirement on signs out every session without a second factor and refuses their refresh tokens.** Apps' users sign
  in again, once.
- **Redeeming a recovery code checks up to ten password hashes.** That is slow, but it happens rarely, and lockout counts the
  failures.
- **A new package**, more pages, and new texts that await a native speaker's review in French and Creole.
- **The contract grows**, without breaking anything: `mfaEnabled`, `mfa`, the reset endpoint, and `amr` in the ID token.

### Follow-ups

- Passkeys (step 5's next ADR): Identity 10's passkey methods keep their state in `TwoFactorUserIdScheme` too, so they meet the same
  question.
- Requiring a second factor for one user, or for a tenant's administrators only, when a product needs it.
- `acr` and `acr_values`, for an app that asks for a second factor in a tenant where it is optional.
- Security notices by email (an authenticator added or removed, a recovery code used), as new ADR-0016 messages, with the password
  change notice ADR-0014 already lists.
- Limits per account on codes, with the rate limiting ADR.
- A tenant's `mfa` in the seed file (ADR-0009).
- Found while drafting this ADR: Identity's options are one per app. `AddIdentityCore<User>`'s settings (confirmed email, password
  rules) also apply to a host app's own Identity, and its settings to AuthServer's. This needs its own fix.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Identity's two-factor sign-in as it is, with AuthServer registering `Identity.TwoFactorUserId` | The scheme's name is Identity's. A host app that calls `AddIdentity` registers it too: the registration fails, or AuthServer writes the host's cookie (CLAUDE.md rule 4) |
| The step between in the session cookie, marked as partial | Every check that accepts a session would have to tell a partial one from a full one, and a forgotten check would open the console or an authorization to a password alone. A separate cookie that nothing else accepts fails closed |
| Identity's default storage, in plain text | A copy of the database gives away every user's second factor |
| Identity's `ProtectPersonalData` | It encrypts email addresses and user names too, and needs a deterministic lookup protector: it breaks the admin API's search by part of an address (ADR-0007). It is all or nothing |
| Recovery codes encrypted with Data Protection, like the key | They would be lost with the key ring, along with the keys they are meant to replace |
| A TOTP check of our own, with a narrower window and replay refused by time step | CLAUDE.md rule 2: no protocol or crypto code of our own. Identity's check, a code accepted once and the ceiling of 100 cover most of it |
| QR code in the browser, with a script such as qrcode.js (MIT) | Pages run no script. Every embedding host would serve one, and need a content security policy to keep it safe |
| QRCoder 1.10.0 (MIT) | Its `net8.0` build depends on `System.Drawing.Common`, which works only on Windows since .NET 6. More than an SVG needs |
| No QR code, the key typed by hand | 32 characters typed on a phone. Most users scan |
| Remembered browsers ("don't ask again on this device") | Another long-lived cookie to protect and to revoke. "Keep me signed in" already spares a second step at each visit |
| The requirement checked at sign-in only | Sessions and refresh tokens from before the switch would keep entering apps, and the exit test would fail |
| A code sent by email as the second factor | The email address is already the way to reset the password, so it is not a second factor |
