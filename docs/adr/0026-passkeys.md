# ADR-0026: Passkeys

- **Status:** Accepted, amended by [ADR-0027](0027-keeping-a-required-second-factor.md)
- **Date:** 2026-12-26
- **Deciders:** Project owner
- **Related:** amends [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md) (who sets up an authenticator at
  sign-in, and what an administrator's reset removes); [ADR-0001](0001-tenancy-model.md) (tenant-owned tables, one host for all
  tenants), [ADR-0002](0002-server-side-sessions.md) (sessions and their `amr`), [ADR-0006](0006-audit-events.md) (events),
  [ADR-0014](0014-self-service-account-pages.md) (account pages), [ADR-0016](0016-localization-branding-and-email-templates.md) and
  [ADR-0018](0018-names-only-in-administrators-password-links.md) (emails),
  [ADR-0022](0022-one-attempt-counted-at-a-time.md) (the user's row held),
  [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (rate limits), [ADR-0024](0024-password-policy.md) (blocked
  passwords), [vision](../vision.md) (step 5)

## Context

A passkey is a key pair that a phone, a computer, a password manager or a security key keeps for one website. The person unlocks it
with a fingerprint, a face or a PIN, and it signs a challenge from the server. The server only keeps the public key.

- **The last part of step 5.** The offering lists "MFA: TOTP with recovery codes, passkeys; required per tenant or per user".
  ADR-0021 left passkeys to an ADR of their own.
- **Codes can be phished, passkeys can't.** A fake sign-in page can pass on a password and a code. A browser only uses a passkey on
  the domain it was made for.
- **What NIST says** (SP 800-63B-4, read on 2026-12-26):
  - A key unlocked by a PIN or a fingerprint is a multi-factor authenticator by itself. Synced passkeys are allowed at AAL2, the
    level of a password with a code, and not at AAL3.
  - A server at AAL2 must offer at least one method that can't be phished. AuthServer has none today.
  - When a sign-in method is added to an account, the person must be told through another channel.
- **What Keycloak does** (its documentation and source, 2026-12-26): a button and the browser's autofill on the sign-in form. A
  passkey replaces the password and skips the second factor. The passkey step doesn't check for a temporary lockout.

### What Identity 10 offers

Checked in version 10.0.16: its source, and a spike with AuthServer's own database and a software passkey.

| Finding | What it means here |
| --- | --- |
| `SignInManager`'s passkey methods keep the challenge in Identity's two-factor cookie | That cookie is a host app's. AuthServer refuses these methods today |
| `PasskeyHandler<User>` does the checks alone, and hands the challenge's state to its caller | AuthServer can use it and keep the state itself. The spike did |
| Its options (`IdentityPasskeyOptions`) are shared by the whole app | A host app's could weaken AuthServer's. The handler takes an options object of its own |
| The passkey's domain is the request's `Host` header by default | AuthServer must set it |
| Identity's passkey table only exists with schema version 3, an app-wide option | AuthServer needs a table of its own. The store's passkey methods can be overridden: the spike did, with row-level security |
| The same answer from a passkey is accepted twice when the passkey sends no counter, and synced ones don't | AuthServer must refuse the second |
| Any exception becomes a refusal, a database error included, and its message can quote what the browser sent | AuthServer must log the type and never the message |
| Adding or removing a passkey doesn't change the security stamp | Ending sessions is AuthServer's part |

### One domain for all tenants

Tenants share a host (`https://<server>/t/<tenant>`), and a passkey belongs to a domain, not to a path. So a browser can offer a
passkey made in another tenant. The spike confirms that the server refuses it: the user isn't found in the URL's tenant. A passkey
can't belong to an IP address, and one made for a domain never works on another.

## Decision

A passkey is a complete sign-in: chosen on the sign-in page without typing anything, always unlocked by the person, and counted as
two factors. Identity's `PasskeyHandler` does the checks, with AuthServer's own options, table and handling of the challenge.

### Signing in

- **From the sign-in page:** a button, "Sign in with a passkey", and the browser's autofill in the email field. The page never says
  whether an account has a passkey: it asks for any passkey of this domain.
- **The person must unlock it** (`userVerification: required`). An answer without that is refused.
- **It counts as two factors**, so it satisfies a tenant whose `mfa` is `required`, with no code after it. The session's `amr` is
  `pop`, `mfa`. `pop` ("proof of possession of a key") is a registered value that doesn't claim that the key is in hardware, which
  AuthServer doesn't know.
- **"Keep me signed in"** applies as it does with a password.
- **Every refusal gets one answer:** "This passkey can't be used here. Try again, or use your password." That covers an unknown or
  removed passkey, another tenant's, a disabled user and an expired page. The page comes back with a new challenge.
- **An unconfirmed address** is treated as after the right password: no session, and the page can send a new confirmation link.

### After a password

- **A passkey also works as the second step.** When a password needs one (ADR-0021), a user who has a passkey can use it instead of
  a code. It must be the same user's. `amr` is then `pwd`, `pop`, `mfa`.
- **A user with a passkey has a second factor** (amends ADR-0021). In a tenant that requires one, a user with a passkey and no
  authenticator is asked for the passkey, and never offered to set up an authenticator there. Otherwise, someone who only has the
  password could set up their own.
- **Adding a passkey doesn't turn two-step sign-in on.** Where the tenant doesn't require it, the password alone still works for a
  user without an authenticator. Otherwise, losing the only passkey would lock the user out: passkeys have no recovery codes.
- **Setting up at the first sign-in stays with the authenticator app** in a tenant that requires a second factor, so every new
  user gets recovery codes. They can add a passkey right after.
- **Every user keeps a password.** Accounts without one are a follow-up.

### Lockout and limits

- **A refused passkey never counts** toward the lockout, nor toward the 100 wrong passwords. A signature can't be guessed, and
  counting would let anyone lock an account.
- **A passkey works while the account is locked out or its password is blocked.** Both protect the password. A successful passkey
  resets neither count. Disabling a user stops their passkeys too.
- **Rate limits** are those of the second step: `EnterSignInAsync` without an email address, with refusals counted per IP address.

### The account page

- **"Passkeys"**, under `SignedInPolicy`, lists each one with its name, when it was added and when it was last used.
- **Adding** asks for the password again, and for a code when the user has an authenticator (`CurrentPassword.CheckAsync`), then for a
  name of up to 60 characters. A stolen session can't add one. A user can have 20.
- **An email tells the user**, at their confirmed address: a new message, `passkey_added`, without names or a link, with the time
  (`{{changed_at}}`). Best effort, as for `email_changed`: the event's `notice` member says whether it went.
- **Removing** asks again too. It changes the security stamp, so the user's other sessions end and this browser stays signed in.
- **A new password keeps the passkeys.** The page shown after an emailed link sets one says that they still work and where to
  remove them, since someone else could have added one.

### The domain

- **It's the host of `AuthServer:PublicOrigin`**, never the request's `Host`. In Development without that setting, it's the
  request's.
- **`AuthServer:Passkeys:Domain`** can name a parent domain (`example.com` for `id.example.com`), for a server that may move to
  another host under it. Startup fails when it isn't the host or a parent of it.
- **Changing the domain loses every passkey.** The README says so where it describes the setting.
- **The browser's origin** must be exactly the public origin. An answer from an embedded page (`crossOrigin`) is refused.
- **On an IP address, passkeys are off:** no button, and no section on the account page.
- **What the browser shows:** the passkey is labelled with the email address and the tenant's name, `ada@example.com (Acme Travel)`,
  so a person with accounts in two tenants can tell them apart. Its handle is the user's id, which no two users of the server
  share, so one tenant's passkey never replaces another's.

### The challenge

- **It travels in a hidden field**, protected with Data Protection, like a new authenticator's key (ADR-0021): no cookie, no table,
  and nothing stored for visitors who never sign in. Its purpose names the tenant and what it's for, and the user when adding. It
  lasts one hour on the sign-in pages, which people leave open, and 10 minutes when adding.
- **An answer works once.** It's refused when its challenge was made at or before the passkey's last use. That is decided while
  holding the user's row (ADR-0022), and the last use and the counter are saved with it.

### The script

AuthServer's pages have no script today, and a passkey needs one: only `navigator.credentials` can reach it.

- **One small static file**, `js/passkeys.js`, next to the style sheet, on the pages that need it. No framework, nothing inline, no
  request of its own. It works under a `script-src 'self'` policy.
- **It reads the options from the page**, asks the browser, and posts the answer through a form of its own, with the antiforgery
  token. What was typed in the password form isn't sent. Its texts come from the page, in the page's language.
- **Without script, or in an older browser, the button stays hidden** and the page works as before. It needs Chrome or Edge 129,
  Firefox 119 or Safari 18.4.

### Storage

A new table, `auth.user_passkeys`, tenant-owned with row-level security:

| Column | Holds |
| --- | --- |
| `id` | AuthServer's own id, the one that events and URLs use |
| `tenant_id`, `user_id` | The owner. Erasing a user deletes the rows |
| `credential_id` | The passkey's id, unique within the tenant |
| `public_key`, `sign_count`, `backup_eligible`, `backed_up`, `transports` | What the checks need |
| `attestation_object` | What the authenticator said of itself, for a later rule on models |
| `name`, `created_at`, `last_used_at` | What the account page shows |

- **`AuthServerUserStore` overrides Identity's passkey store methods** to use it. Identity's schema version isn't touched.
- **AuthServer creates the handler itself**, with its own options: a discoverable passkey and verification required, no attestation
  asked. It isn't registered as `IPasskeyHandler<User>`. `SignInManager`'s own passkey methods stay refused.
- **Nothing in it is secret.** A public key can't sign.

### Administrators and events

- **One reset for everything** (amends ADR-0021): the console's "Remove two-step sign-in" and `POST /users/{id}/mfa/reset` also
  remove the user's passkeys, and still end their sessions and refresh tokens. The console asks for the password again as today.
- **The console's user page** shows how many passkeys the user has, never their names. The admin API's users gain `passkeyCount`.
  `mfaEnabled` keeps its meaning: an authenticator app.
- **Events:** `user.passkey_added` and `user.passkey_removed`, with the passkey's id. A refused passkey is `user.sign_in_failed` with
  the reason `passkey_refused`, without a subject, unless a password already named the user. A valid passkey of a disabled user gives
  the reason `disabled` with its subject. No event holds a passkey's name.

### Tests

- A software passkey in `tests/Shared` signs like a real one. The spike's has about 50 lines and needs no package.
- A regression test for each refusal: another tenant, another user at the second step, another origin, no verification, an answer sent
  twice (also at once), an expired or changed challenge, a disabled user. Others check that someone with only a password can't set up
  an authenticator, that refusals never lock an account, and that a host app's `IdentityPasskeyOptions` change nothing.
- The script is checked in a real browser with a virtual authenticator before the merge. CI has no browser yet (follow-up).

## Consequences

### Positive

- Users get a sign-in that can't be phished, with nothing to type, and tenants that require a second factor get one that is quicker
  than a code.
- The checks are Identity's. No new package, no new cookie, and a host app's Identity stays as it is.
- An attacker who locks an account by typing wrong passwords no longer stops a user who has a passkey.

### Negative / costs

- **The password is still there**, so an account with a passkey can still be phished through it, unless a code is needed after it.
- **Someone who knows a password can add a passkey**, where no second factor is asked, and it outlives a password change. The email,
  the list and the text after a new password are what reveals it.
- **AuthServer's pages have a script to maintain**, and CI doesn't run it.
- **The domain is a lasting choice.** Tenants that later get a host name of their own (ADR-0001's follow-up) start without passkeys
  there, unless the setting names a common parent.
- **A browser may offer another tenant's passkey**, or a host app's own on the same domain, which AuthServer then refuses.
- **A right answer can be refused once**: when the same synced passkey signed in on another device after this page was opened. The
  next try works.
- **Losing the only passkey** in a tenant that requires a second factor, without an authenticator, takes an administrator. That can
  only happen to users who had a passkey before the tenant started to require one.
- **Old security keys** that can't store a passkey don't work.

### Follow-ups

- Accounts without a password, and a tenant setting that asks for a passkey rather than any second factor.
- A passkey where the password is asked again: the account pages, and ADR-0011's console actions.
- A passkey as the setup at the first sign-in, with recovery codes.
- Telling the browser when a passkey is removed or an address changes (the WebAuthn signal methods, not in Firefox yet).
- A tenant's rule on which authenticators it accepts, such as no synced passkeys. That needs attestation.
- Sharing passkeys between a server's host names (`/.well-known/webauthn`), with a host name per tenant.
- A browser test in CI. Renaming a passkey.
- ADR-0021's other email notices, on the model of `passkey_added`.

## Alternatives considered

| Option | Why not |
| --- | --- |
| A passkey only as a second factor, after the password | Keeps the password in every sign-in, for a method that already proves two factors. Nothing gets quicker, and the password stays the part that is phished |
| Identity's `SignInManager` passkey methods as they are | They read and write the host app's two-factor cookie, and never keep the user signed in |
| `Fido2` 4.3.3 (fido2-net-lib, MIT) | A library made for this, and maintained. But it adds a package and its dependencies, `NSec.Cryptography` among them, for checks that Identity already ships |
| Identity's own passkey table | It needs `IdentityOptions.Stores.SchemaVersion` at 3, which would also change a host app's Identity model. Its key is the credential id alone, across tenants |
| The challenge in a cookie of its own | One more cookie, and two sign-in tabs overwrite each other's |
| Challenges in a table | A row for every visit to the sign-in page, by anyone |
| Refused passkeys count toward the lockout, and a locked account refuses passkeys | Protects nothing, since signatures can't be guessed, and gives anyone who types wrong passwords a way to stop a passkey user |
| Adding a passkey turns two-step sign-in on | Stronger, since the password alone would no longer work. But a lost phone would lock the user out, without recovery codes |
| A new password removes every passkey | Closes the gap above. But people who use passkeys are those who forget their password, and each reset would cost them all their passkeys |
| A domain for each tenant from the start | Needs host names per tenant, which ADR-0001 leaves for later |
