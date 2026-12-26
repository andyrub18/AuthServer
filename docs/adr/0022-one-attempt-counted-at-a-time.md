# ADR-0022: Each user's attempts are counted one at a time

- **Status:** Accepted, amended by [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md)
- **Date:** 2026-12-25
- **Deciders:** Project owner
- **Related:** amends [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md) (what is stored about codes,
  and what stops two sent at once); [ADR-0014](0014-self-service-account-pages.md) (unconfirmed accounts' wrong passwords count),
  [ADR-0011](0011-administrator-takeover-safeguards.md) (the password asked again), [ADR-0008](0008-contract-suite.md)
  (transactions tried again), [ADR-0006](0006-audit-events.md) (events), [vision](../vision.md) (follow-ups)

## Context

Lockout is what limits guessing: 5 failures lock an account for 5 minutes. It works only if every failure is counted.

**Passwords.** Identity loads the user, checks the password, then saves the count, guarded by the user row's concurrency stamp. Of
several attempts sent at once, one save wins and the others fail, so their failures go uncounted. Identity (10.0.16, read in its
source) answers "failed" when a save fails, even to the right password. But when the count is already 0 a right password has
nothing to reset, so nothing is saved and it is accepted.

Measured on 2026-12-25 against the real Host and PostgreSQL: 40 passwords sent at once to one account whose count was 0, 39 of
them wrong. In each of 3 rounds, 1 failure was counted, the account wasn't locked, and the right password signed in. So one
counted failure buys as many guesses as can be sent at once. This holds for the sign-in page and wherever the password is asked
again.

**Codes.** ADR-0021's security review (2026-12-21) found the same for the second factor's codes, and a second gap: only the last
code accepted was remembered, so an earlier one was accepted again after a later one. Both were fixed then, because ADR-0021's
rules require it. Two sentences of ADR-0021 no longer describe how:

- it stores "the last code accepted and when";
- "the user row's concurrency stamp makes the second of two redemptions sent at once fail".

Other facts the decision relies on:

- `IUserLockStore.RunLockedAsync` runs work in a transaction that holds the user's row (`SELECT … FOR UPDATE`) and reads the user
  again once it is held. A request that waits for the row keeps a database connection while it waits.
- Checking one password hash took about 85 ms on the development machine. Sending a password needs no session and no earlier
  step, only an address. Sending a code needs the right password first.
- `CheckPasswordSignInAsync` is virtual. Identity's `PasswordSignInAsync` and AuthServer's `CurrentPassword` both go through it.

## Decision

Whether an attempt succeeds is decided, and its failure counted, while holding the user's row, for passwords as for codes; a
password's hash is checked before the row is held.

### Passwords

`AuthServerSignInManager` overrides `CheckPasswordSignInAsync`:

1. **Before the row is held,** as Identity does: an account that can't sign in, or is locked, is refused. Then Identity's
   `CheckPasswordAsync` checks the hash. This is the slow part, and no transaction is open during it.
2. **Holding the row,** with the user read again:
   - an account that is now locked, or can't sign in any more, is refused, **even if the password was right**;
   - if the stored hash is no longer the one that was checked, the attempt fails: the password changed meanwhile;
   - a wrong password is counted with Identity's `AccessFailedAsync`, which locks the account at the fifth;
   - a right one resets the count with Identity's `ResetAccessFailedCountAsync`, except when the user has an authenticator app:
     then only the second step resets it, as today.

So passwords sent at once are treated as if they came one after the other: after five wrong ones in a row the account locks, and
the rest get the locked answer, the right password included. A right one that comes earlier signs in and resets the count, as it
does today.

- **Identity's counter, hasher, limits and answers stay.** Only when they run changes.
- **Unconfirmed accounts** (ADR-0014) take the same path, with their own answer for a right password.
- **Every password check that counts** goes through it: the sign-in page, the account pages and the console's password asked again.
- **Events:** whether an attempt found the account locked, or locked it, is read while holding the row. So a batch records
  `user.locked_out` once, and the attempts after it record the reason `locked_out`, not `wrong_password`.
- **An unknown address** holds no row and opens no transaction.

### Codes: what ADR-0021 now says

- **Stored next to the key:** every code accepted in the last 5 minutes with its time, not only the last one, and the number of
  wrong authenticator codes since the last right one. Both stay protected with Data Protection.
- **Two recovery codes sent at once:** the user's row is held for each check, so the second finds the code already spent. The
  concurrency stamp still guards writers that don't hold the row.
- **Setting up, replacing, removing and new recovery codes** hold the row too, and save everything or nothing.
- A code's check, up to ten hashes for a recovery code, stays inside the lock: it needs the right password first, and lockout
  ends it after five.

ADR-0021's rules don't change.

### Regression tests

- Many wrong passwords sent at once lock the account, with one `user.locked_out` event, on the sign-in page and where the
  password is asked again.
- An unconfirmed account's wrong passwords sent at once lock it too.
- A right password checked just before the account locks, or before the password changes, opens no session.
- A right password still resets the count, and doesn't when the user has an authenticator app.
- The codes' tests exist (`TwoStepSignInTests`).

## Consequences

### Positive

- Lockout holds against attempts sent at once: 5 wrong guesses in a row, whatever the number of connections.
- One rule for passwords and codes, on one mechanism that exists already.
- The audit trail tells wrong passwords from attempts on a locked account.
- No migration, no new setting, no new package.

### Negative / costs

- **A password sign-in opens one more short transaction.** Attempts on the same account wait for each other during it, each
  holding a connection. It runs a few statements and no hash. Different accounts never wait for each other.
- **The hash is still computed for each attempt of a batch,** as today, until the account is seen as locked. Limiting that load is
  the rate limiting ADR's.
- **AuthServer repeats the order of Identity's `CheckPasswordSignInAsync`** (about 20 lines), so an Identity upgrade must be
  compared with it. It already does this for unconfirmed accounts.
- **Locking someone out on purpose** takes five wrong passwords, as before.
- A right password that arrives in the middle of an attack gets the locked answer more often than today.

### Follow-ups

- Rate limiting (step 5): attempts per address and per client, across accounts, which lockout doesn't see.
- Whether a locked account should get the usual answer (vision, account enumeration) stays open.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Hold the row for the whole check, hash included, as codes do | Simplest: wrap Identity's method. But each attempt would hold the row for about 85 ms, and anyone who knows an address can send them: attempts on one account would queue with a connection each, and could use up the server's pool for every tenant. |
| Try again when the save fails on the concurrency stamp | No lock, but the right password in a batch still gets in when the count is 0, since nothing is saved. Under a large batch, attempts run out of tries and go uncounted. |
| Count with one SQL `UPDATE … SET access_failed_count = access_failed_count + 1` | Counts everything without waiting, but replaces Identity's counter and its lockout rule, and saves around the concurrency stamp. |
| Count before checking the hash, and take it back when the password is right | Every sign-in writes twice, and the owner's own correct sign-ins in several tabs could lock the account. |
| Leave it to rate limiting | A limit per client address doesn't stop attempts sent at once from many addresses, and lockout would still not do what it says. Both are needed. |
| Edit ADR-0021's two sentences | An accepted ADR's content doesn't change (`docs/adr/README.md`). |
