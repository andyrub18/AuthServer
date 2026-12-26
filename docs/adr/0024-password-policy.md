# ADR-0024: Passwords: length, a list of common ones, and at most 100 failures in a row

- **Status:** Accepted, amended by [ADR-0025](0025-short-common-words-and-the-password-check.md)
- **Date:** 2026-12-26
- **Deciders:** Project owner
- **Related:** amends [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (the sign-in page's text; answers its
  follow-up on 100 failures); builds on [ADR-0022](0022-one-attempt-counted-at-a-time.md) (failures counted while holding the user's
  row), [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md) (a tenant's `mfa`, the ceiling on codes),
  [ADR-0016](0016-localization-branding-and-email-templates.md) (a tenant's own settings),
  [ADR-0014](0014-self-service-account-pages.md) ("Forgot your password?") and [ADR-0009](0009-container-image-and-seeding.md)
  (seeded passwords); [vision](../vision.md) (principle 3, roadmap step 5)

## Context

The vision promises each tenant its own password policy. Today every tenant gets the same rules, written in the code, and they are
rules that NIST and OWASP now advise against.

### What happens today

- A password needs 8 characters, with an upper case letter, a lower case letter and a digit.
- **Those rules accept bad passwords and refuse good ones.** Of the UK NCSC's 100,000 most used passwords, they accept 1,037,
  `Password1` and `Passw0rd` among them. They refuse `correct horse battery staple`.
- **Nothing ends a slow attack on one account.** Lockout allows 5 attempts every 5 minutes, so about 1,440 a day, for as long as
  the attacker likes.
- **The rules are shared with a host app.** They sit in Identity's `IdentityOptions`, one per app. An app that embeds AuthServer and
  uses Identity itself gets AuthServer's rules, and AuthServer gets the app's (follow-up of ADR-0021).
- Identity counts a password's length in UTF-16 units, so 4 emoji pass for 8 characters. It hashes the text as typed, so `kreyòl`
  typed on a device that sends the accent as a character of its own doesn't match.

### What the standards say

[NIST SP 800-63B-4](https://pages.nist.gov/800-63-4/sp800-63b.html), sections 3.1.1.2 and 3.2.2, read on 2026-12-26:

| Subject | Rule |
| --- | --- |
| Length | At least 15 characters when the password is the only factor. At least 8 when it is always used with a second one. Longest allowed: at least 64. Count Unicode code points |
| Composition | "SHALL NOT impose other composition rules", such as mixtures of character types |
| Expiry | "SHALL NOT require subscribers to change passwords periodically", but force a change after evidence of a leak |
| Blocklist | Compare the whole new password with a list of common, expected or leaked ones, and say why it is refused. The list needs what an attacker is likely to try before the limit. Much larger lists add little |
| Failures | At most 100 in a row, then disable the password until it is set again |
| Unicode | Normalize to NFC before hashing |

- **OWASP** says the same on length, composition and expiry
  ([Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)).
- **Keycloak** starts a realm with no policy and offers many rules. A changed policy doesn't apply to existing users' passwords
  ([server administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html)).
- **Some auditors still ask for the older rules.** PCI DSS 4.0.1 wants 12 characters with letters and digits, and a change every 90
  days without a second factor
  ([SecurityMetrics' summary](https://www.securitymetrics.com/blog/password-updates-and-requirements-in-pci-4); the standard itself
  wasn't read).

### What was tried

With Identity 10.0.16, on 2026-12-26:

- **Identity's validator and hasher can be replaced for AuthServer's user type alone.** `AddIdentityCore` registers them with
  `TryAdd`, so AuthServer's go first. A second Identity user type in the same container kept Identity's own.
- **A blocklist from two free lists works at 8 and 12 characters.** It was scored on the NCSC's list, which it wasn't built from: how
  many of the 100 most used passwords of each length would it accept?

  | Shortest password | Accepted out of 100 |
  | --- | --- |
  | 8 | 3 |
  | 12 | 4 |
  | 15 | 61 |

  At 15 it misses most, because few passwords that long are common at all. There, length does the work.
- **It is small:** 214,317 entries, 707 KB compressed, read in 43 ms, 15 MB in memory.
- **A long password costs no more to check:** 51 ms for 15 characters, 57 ms for 4 million.

## Decision

A new password needs a minimum length, which each tenant sets and which starts at 15, and must not be common or made of the user's own
words. There are no other rules. After 100 wrong passwords in a row, a password stops working until a new one is set through an
emailed link.

### The rules for a new password

1. **Length:** at least the tenant's `passwordMinLength`, counted in Unicode code points. Text that is only spaces is refused.
2. **Not common:** not on the list below.
3. **Not expected:** not one of the user's or the tenant's own words. These are the email address and the part before its `@`, the
   first name, the last name and both together, the tenant's name and slug. They are compared without spaces and punctuation, so
   `acme-travel` is Acme Travel. A word of fewer than 4 characters isn't used.

- **Digits and symbols around a word don't hide it.** Rules 2 and 3 look at the password as typed, then without the digits, symbols
  and spaces at its two ends, ignoring case. So `Password1234567!` is refused, and so is `AcmeTravel2026!` in a tenant called Acme
  Travel. This goes a little further than NIST, which compares whole passwords. A word inside a longer phrase is fine:
  `my password is a secret song` passes.
- **No other rules.** No character types, no expiry, no history, and no longest length but the form's own limit (4 MB).
- **A refusal says why,** in the page's language: too short (with the length), too common, or made of your own words.
- **The page's hint** gives the length and one piece of advice: a few unrelated words together are easy to remember and hard to guess.

They apply wherever a password is set: an emailed link, the change of password page, seeding, and the bootstrap administrator.

### What a tenant sets

- **`passwordMinLength`,** from 8 to 64, 15 at first, next to `mfa`: on the console's tenant settings page and in the admin API's
  `/tenant`. A change records `tenant.settings_changed` with the field `password_min_length`.
- **The console advises keeping 15 unless the tenant requires a second factor,** as NIST does. It doesn't enforce it.
- **Nothing else is a setting.** The list and the 100 failures apply to every tenant.

### Passwords that exist already

They keep working, whatever their length. The rules apply the next time a password is set. Nothing is checked at sign-in: the
stored hash doesn't tell a password's length, and a sign-in page that sometimes asks for a new password is a flow of its own
(follow-up).

### The list

- **Two sources:** [xato's list](https://web.archive.org/web/20150211131735/https://xato.net/passwords/ten-million-passwords/), which
  its author released to the public domain, and [Pwdb](https://github.com/ignis-sec/Pwdb-Public) (MIT). Both are read from
  [SecLists](https://github.com/danielmiessler/SecLists) (MIT). The licenses are kept next to the file.
- **From each:** the 100,000 most used passwords of at least 8 characters, and all of at least 12.
- **A compressed resource in `AuthServer.Core`,** read into memory once, when the first password is set. A small script in the
  repository builds it, so it can be built again.
- **No network call,** so an on-premise server works the same (vision, principle 6).
- **An embedding app can add its own check,** such as a leaked passwords service, by registering another `IPasswordValidator<User>`.

### At most 100 wrong passwords in a row

- **A counter on the user,** `failed_passwords`, goes up with each wrong password, at sign-in and where it is asked again, in the
  same save as the lockout's count, while the user's row is held (ADR-0022). Wrong codes don't count: they have their own ceiling.
- **It goes back to zero** with the right password, even when a code is still to come, or when a link sets a new one.
- **At 100 the password is blocked.** The right one is refused too. Lockout still ends by itself; this doesn't. Sessions already open
  keep working.
- **The way back is a new password,** through "Forgot your password?" or a link that an administrator sends.
- **The answer at sign-in stays the common one,** after one hash (ADR-0023). Its text gains the way out, for everyone: "Invalid email
  or password. After several failed attempts, wait a few minutes before trying again, or set a new password." The account pages and
  the console, where the user is signed in, say plainly that the password is blocked.
- **Administrators see it:** the console's user page shows that the password is blocked, next to the button that sends a link.

### Audit

| Code | Actor | Subject | When |
| --- | --- | --- | --- |
| `user.password_blocked` | `anonymous`, or the signed-in user | the user | The 100th wrong password in a row |

`user.sign_in_failed` and `user.reauthentication_failed` gain the reason `password_blocked`, for attempts after that.

### Where it lives

- **One validator and one hasher in `AuthServer.Core`,** registered before `AddIdentityCore`, for AuthServer's `User` only.
  - The validator reads the current tenant. AuthServer stops setting Identity's `PasswordOptions`, so a host app's stay its own.
  - The hasher is Identity's. It only normalizes the text to NFC first, both when hashing and when checking. Text that can't be
    normalized is refused as a new password, and checked as typed at sign-in.
- **Migration:** `tenants.password_min_length` (15) and `users.failed_passwords` (0). No package.

### Regression tests

- Each rule refuses with its own text, in the three languages, on both pages that set a password. Seeding and the bootstrap
  administrator follow the same rules.
- A passphrase of the right length passes with no digit and no capital letter. Emoji count one each.
- The tenant's length applies to its users alone, and values outside 8 to 64 are refused.
- An existing shorter password still signs in after the tenant raises the length.
- The same password typed composed and decomposed signs in.
- After 100 wrong passwords the right one is refused, with the common answer and one hash. A new password through a link works. The
  99th failure followed by the right password starts the count again.
- Wrong passwords sent at once each count toward the 100. Wrong codes don't.
- One `user.password_blocked` event, and no password in any log.
- A host app's own `IdentityOptions.Password` is unchanged by AuthServer, and doesn't change AuthServer's rules.

## Consequences

### Positive

- Someone who guesses on one account gets 100 tries between two of its owner's sign-ins, instead of 1,440 a day without end. The list
  covers most of what they would try first.
- Users can choose a phrase they remember, and aren't told to add a digit to a weak word.
- The rules match NIST's and OWASP's, which helps with the outside security review (principle 7) and with customers' questionnaires.
- An embedding app's own password rules are no longer touched.

### Negative / costs

- **15 characters is more than many people expect,** and more people will ask for a reset at first. A tenant can lower it.
- **Anyone who knows an email address can block its password.** At lockout's pace it takes 100 wrong passwords and about 95 minutes.
  The owner then has to set a new one by email. Today the same person can already keep the account locked, but only while they go on.
- **The way back needs email.** If the relay is down and the only operator's password is blocked, someone with access to the database
  must reset the counter. The README will say how.
- **A blocked user isn't told at sign-in.** They read the common text, which now says what to do.
- **Existing weak passwords stay** until their owners change them.
- **Leaked passwords that aren't common get through.** A password stolen from another site, tried once with the same address, isn't
  stopped by the list, the lockout or the ceiling. A second factor stops it.
- **The list ages.** Its sources date from 2015 and 2020.
- **Contract:** `/tenant` gains `passwordMinLength`. Seed files and bootstrap settings with a shorter password for a **new** user stop
  startup, with the reason.

### Follow-ups

- Checking new passwords against [Pwned Passwords](https://haveibeenpwned.com/API/v3), as an operator's option: it would catch reused,
  leaked passwords. It sends the first 5 characters of a hash to an outside service, so it would never be on by default.
- An administrator's way to block a password at once, when it is known to have leaked, as NIST asks. Until then they can disable the
  user, or end the sessions and send a link.
- Asking for a new password after a right one that no longer meets the rules.
- An email to the owner when their password is blocked, with the security notices already listed in the vision.
- Identity's 100,000 iterations are fewer than the 220,000 that OWASP recommends for PBKDF2 with SHA-512 (51 ms and 126 ms here).
  Raising them more than doubles the cost of every check that ADR-0023 limits, so it needs its own look.
- A button that shows the password while typing, which NIST recommends. It needs a script, and the pages have none.
- `passwordMinLength` in the seed file, with `mfa` (follow-up of ADR-0021).
- The rest of Identity's options that a host app shares: lockout and confirmed email.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Keep today's rules and let each tenant change them | Familiar, and Identity has them. But NIST forbids composition rules, and the numbers above show why: they accept `Password1` and refuse a good phrase |
| Keycloak's way: a long list of rules to pick from (character types, expiry, history, patterns) | It satisfies every auditor. It is also a lot of code and texts in three languages, for rules that make passwords weaker, before any customer has asked. A customer who must have one, for PCI DSS for example, would be the reason for an ADR |
| 12 characters at first | Easier to accept, and enough against online guessing with the list and the ceiling. But NIST and OWASP both call it too short without a second factor, and a length can't be raised later for passwords that exist. Starting strict is the easier direction to change |
| 8 characters when the tenant requires a second factor, 15 otherwise, decided by the server | It is NIST's rule exactly. But a tenant that stops requiring the second factor would keep its short passwords, and the rule would change without anyone touching it. A plain number is clearer |
| Pwned Passwords instead of a built-in list | It knows far more passwords and stays current, with no license terms. But it needs the internet at each password change, against principle 6, and its download is too large to ship |
| `zxcvbn` ports, such as `zxcvbn-core` (MIT) | A score is hard to explain to a user who is refused, its dictionaries are mostly English, the package was last updated in 2021, and it is a dependency for one check |
| More lockout instead of a ceiling: 5 minutes, then 10, up to an hour | Slows an attack further and blocks nobody for good. But it never ends, so it doesn't meet NIST's limit, and someone can keep the owner out for an hour with 5 attempts |
| No ceiling: the lockout, the rate limits and the list are enough | With the list, 1,440 guesses a day are unlikely to find a password. But they go on for ever, and an outside review would report it |
