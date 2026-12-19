# ADR-0020: Seeded passwords need a verified address

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Project owner
- **Related:** amends [ADR-0009](0009-container-image-and-seeding.md) (seeded users); [ADR-0010](0010-seeding-and-tenants-changes.md)
  (seeding and what exists), [ADR-0019](0019-registration-sets-the-password-through-its-link.md) (passwords set before an
  address is proven), [ADR-0014](0014-self-service-account-pages.md) (the sign-in page's confirmation link),
  [ADR-0004](0004-admin-api-and-service-clients.md) (accounts registered by someone else), [vision](../vision.md) (follow-ups)

## Context

ADR-0019 closed a case of account pre-hijacking: a password chosen before an address is proven must not survive the owner's
confirmation. Registration no longer takes a password. ADR-0019 says that afterwards, the only accounts with an unconfirmed
address and a password are those whose address an administrator changed, and those users chose their own passwords.

Its security review (2026-12-19) found another kind: a seeded user with a password and an unverified address.

- A seed file's user may have a `password` (written as `${NAME}`, from the environment, outside Development and Testing) and
  `emailVerified`, which is `false` when left out (ADR-0009).
- Seeding creates such a user with the password and an unconfirmed address (`UserAdminService.CreateWithPasswordAsync`).
- Whoever knows the password, from the file or its environment, signs in with it. The sign-in page sends a confirmation link,
  since the password is right (ADR-0014).
- If the address's owner clicks it, the account is confirmed, and the seeded password still signs in. The account's tokens say
  `email_verified: true`. That is ADR-0019's case, with whoever holds the seed password in the registrant's place.

Other facts the decision relies on:

- ADR-0009 already says a user with a password "needs `emailVerified` to sign in". The README says `emailVerified` stands for
  the proof a confirmation link gives.
- Seeding checks every user entry in the file before anything is written, existing users included: the reader checks what needs
  no database, then the server checks names and its password rules (ADR-0009). A seeded user who exists is never changed
  (ADR-0009, ADR-0010).
- The bootstrap administrator (`AuthServer:Bootstrap`) is created with a confirmed address. The admin API and the console create
  users without a password. So seeding is the only other way to get an account whose password predates the proof of its address.
- The repository's seed files and tests give every seeded user with a password `emailVerified: true`, except two tests about
  other rules. The contract suite's seed file has no users.
- Nothing is released. Only development databases may hold such users.
- PR #20 (ADR-0019) added a warning to the README's seeding section. A warning is easy to miss, and a seed file is often copied
  from an example.

## Decision

Seeding refuses a user with a `password` unless `emailVerified` is `true`: whoever writes a password into a seed file vouches for
the address it goes with.

- **The rule** is the reader's, since it needs no database. It applies to every user entry in the file, as the other user
  checks do, and stops startup before anything is written. The message names the user by tenant, position and id, never by
  address or password (CLAUDE.md rule 7): for example, `tenant 'acme', user 2: a user with a password needs "emailVerified": true;
  leave the password out to invite them instead.`
- **Allowed, as today:**
  - a password with `emailVerified: true`: the user signs in at once;
  - no password, verified or not: the user is invited, and seeding sends no email.
- **Users who exist stay as they are** (ADR-0009, ADR-0010). An unverified user seeded with a password before this decision
  keeps it, even after the entry is fixed. Only development databases may hold one. The console's user page shows it as
  active and unverified, and offers the link that verifies the address and sets a new password.
- **A file that broke the rule** stops the next start once, until the entry is fixed: add `"emailVerified": true`, or take the
  password out. This depends only on the file, never on what a tenant does in the console or the admin API, so ADR-0010's
  promise holds.
- **ADR-0019's statement becomes true going forward:** after this decision, new accounts with an unconfirmed address and a
  password come only from an administrator changing an address.
- **Docs:** the README's seeding section states the rule in place of its warning; the vision's follow-up is closed.

### Regression tests

- **Reader:** a user with a password and `emailVerified` left out, or `false`, is refused, and the message names neither the
  address nor the password. A password with `emailVerified: true`, and a user without a password either way, are accepted.
- **Startup:** a file with such a user stops startup before anything is written: none of the file's tenants, clients or users
  exist afterwards.
- **What exists:** an entry that breaks the rule stops startup even when its user exists, and leaves that user unchanged.
- **Existing tests** that seed a password without `emailVerified` for another reason (the password rules, the reader's
  references) add `"emailVerified": true`.

## Consequences

### Positive

- No new account gets a password before the proof of its address, through any of AuthServer's ways in: registration
  (ADR-0019), invitations, the admin API, the console, the bootstrap administrator, or seeding.
- The rule is visible where the mistake is made: startup names the entry, instead of a README warning someone must find.
- One rule, checked with the others, before anything is written. No migration, no new setting, no change to sign-in.

### Negative / costs

- A seed file that gives a password to an unverified user stops startup until it's fixed. Nothing is released, so only
  development files can have one.
- A consumer can no longer seed a user who signs in only after confirming their address through the sign-in page. To test the
  confirmation flow, they seed an invited user, or an administrator changes a user's address.
- An operator who writes `"emailVerified": true` without knowing the address is theirs still creates the risk. The rule makes
  them say so; it can't check it.
- Unverified users seeded with a password before this decision keep it (development databases only).

### Follow-ups

- None. Asking for a new password on the sign-in page's confirmation link stays open as an alternative, should another kind of
  account need it (see below).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Keep the README's warning (PR #20) | A note in the docs for a mistake the reader can refuse in one check. Seed files get copied from examples and moved between environments, and a fixture's file used against a staging server with real addresses would recreate ADR-0019's case. |
| A password implies a verified address: seeding confirms it whatever `emailVerified` says | Silent: a file that says `"emailVerified": false` gets the opposite. Refusing says what to change. |
| Store the password, but make the sign-in page's link for an unconfirmed account with a password set a new one (`Invitation` instead of `EmailVerification`) | Closes the case for every such account, seeded or not. But it changes what ADR-0014 and ADR-0019 just kept: users whose address an administrator changed would choose a password again. It also changes sign-in for a case only operators create, which a check on their file prevents. |
| Seeded passwords only in Development and Testing | ADR-0009 allowed passwords in every environment, by environment variable, on the owner's choice (2026-12-15): consumers' tests run the image in Production with users who sign in. A verified address is the condition that matters, not the environment. |
