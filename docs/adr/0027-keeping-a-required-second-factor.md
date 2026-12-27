# ADR-0027: Keeping a required second factor

- **Status:** Accepted, amended by [ADR-0028](0028-requiring-a-second-factor-for-one-user.md)
- **Date:** 2026-12-27
- **Deciders:** Project owner
- **Related:** amends [ADR-0026](0026-passkeys.md) (removing a passkey);
  [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md) (the same rule for an authenticator app),
  [ADR-0022](0022-one-attempt-counted-at-a-time.md) (the user's row held), [vision](../vision.md) (ADR-0026's security review)

## Context

A tenant can require a second factor (`mfa`, ADR-0021). A user can have two kinds: an authenticator app, or a passkey (ADR-0026).

- **For the app, there's a rule.** ADR-0021 refuses to remove it while the tenant requires a second factor. The page offers to replace
  it instead.
- **For a passkey, there's none.** The security review of ADR-0026 (2026-12-27) tried it: a user whose only second factor is a passkey
  can remove it.

After that, the user is like a new one. Their password alone leads to setting up an authenticator app, so whoever knows the password
can set up their own. ADR-0026 stops that person while the passkey exists, and the removal undoes it.

**Who is concerned.** Only users with a passkey and no authenticator app, in a tenant that requires a second factor. In such a tenant,
the first sign-in sets up an app, and users can't remove it. So these users had their passkey before the tenant's requirement. A
likely way there: someone gets a new phone, and removes the old phone's passkey before adding the new one.

### What others say

Read on 2026-12-27.

| Source | What it says |
| --- | --- |
| NIST SP 800-63B-4, binding an authenticator (4.1.2.1) | Adding one takes the highest level the account can reach, up to the new one's. An account left with a password alone can therefore get a second factor with the password alone |
| The same section | Services should encourage people to keep at least two separate means of authentication |
| The same document, invalidation | A service must promptly invalidate an authenticator when the person asks, after judging whether the request is really theirs |
| Keycloak's administration guide | Removing a second factor from the account can ask for an existing one first (step-up authentication). We found nothing about the last one |

The third line speaks against refusing. The Decision keeps a way to remove any passkey, in two steps.

## Decision

Where the tenant requires a second factor, a user can't remove their last passkey while they have no authenticator app. They add
another passkey or set up an app first, then remove it.

| The user has | And removes | Today | From now on |
| --- | --- | --- | --- |
| An app, with or without passkeys | The app | Refused (ADR-0021) | Refused |
| An app and passkeys | Any passkey | Allowed | Allowed |
| Several passkeys, no app | One of them | Allowed | Allowed |
| One passkey, no app | That passkey | Allowed | **Refused** |

In a tenant that doesn't require a second factor, nothing changes.

- **The page says why, and what to do.** Instead of asking for the password, the page that removes a passkey says that a second factor
  is required here and that this is the user's only one. It links to adding a passkey and to setting up an authenticator app. The text
  is in the three languages. The list keeps its "Remove" link, which leads there.
- **It's decided while holding the user's row** (ADR-0022), by the service that removes the passkey, with the passkeys and the app as
  they are then. The page's own check only chooses what to show. So two passkeys removed at once can't both go.
- **The tenant's setting is the one in force for the request**, as for the authenticator app.
- **Nothing is recorded** for this refusal, as for the app: no password was checked and nothing changed.
- **Administrators keep their way out.** The console's reset and `POST /users/{id}/mfa/reset` still remove everything, the last
  passkey included. The user then sets up an app at the next sign-in, with their password (ADR-0021).

## Consequences

### Positive

- Where a second factor is required, nothing a user does on their account page brings it back to a password alone.
- One rule for both kinds of second factor.

### Negative / costs

- **A lost or stolen phone takes two steps:** adding another passkey or an app, then removing the old passkey. Each asks for the
  password. Until then the old passkey still works, but only for someone who can also unlock it.
- **A user who is signed out and has lost their only passkey** needs an administrator, as before.
- **An administrator's reset still leads to the password alone.** Whoever knows the password can then be the first to set up an app.
  ADR-0021 accepted this for the reset, and this ADR doesn't change it.

### Follow-ups

- Replacing a passkey in one step, with one password: the new one added, then the old one removed.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Allow it, as today | Simplest, and closest to NIST's "promptly". But the user doesn't see that the account is back to a password alone, in a tenant that chose to forbid that |
| Allow it, with a warning on the page | Leaves a rule of the tenant to each user's choice. ADR-0021 doesn't do that for the app |
| Allow it, then refuse to set up an app with the password alone | Closes the gap fully. But the user is locked out at the next sign-in, until an administrator helps |
| Allow it once a new second factor is set up on the same page | The best for the person, but a flow of its own for a rare case. The two steps exist already (see Follow-ups) |
| Hide "Remove" for that passkey | The user can't tell why it's missing, or what to do about it |
