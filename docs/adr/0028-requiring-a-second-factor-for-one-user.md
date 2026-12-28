# ADR-0028: Requiring a second factor for one user

- **Status:** Accepted, amended by [ADR-0030](0030-upstream-openid-connect-per-tenant.md)
- **Date:** 2026-12-27
- **Deciders:** Project owner
- **Related:** extends [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md) (a tenant's requirement) and
  [ADR-0027](0027-keeping-a-required-second-factor.md) (keeping a required second factor);
  [ADR-0004](0004-admin-api-and-service-clients.md) and [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (the admin API),
  [ADR-0006](0006-audit-events.md) (audit events), [ADR-0011](0011-administrator-takeover-safeguards.md) (the password asked for an
  action on another administrator), [vision](../vision.md) (step 5)

## Context

- **It's the last item of step 5.** The offering lists "MFA: TOTP with recovery codes, passkeys; required per tenant or per user".
  ADR-0021 built the tenant's requirement and left this one for later.
- **Today it's everyone or nobody.** A tenant's `mfa` is `optional` or `required`. A tenant that wants a second factor for the few
  people who approve payments must ask all of its users for one, or rely on each of them to choose it.
- **AuthServer can't tell who those people are.** It holds no role of any app (CLAUDE.md, rule 3). The product knows, so the product's
  back end, or an administrator, has to say it for each user.
- **The tenant's requirement is read in five places:** at sign-in after the password, when an authenticator app is set up at
  sign-in, in the session cookie's validation, at the token endpoint, and on the pages that remove an app or a passkey. A
  requirement of a user's own that one of them misses is a way around it.

### What others do

Read on 2026-12-27.

| Product | A requirement for one user | Sessions already open |
| --- | --- | --- |
| [Microsoft Entra ID](https://learn.microsoft.com/en-us/entra/identity/authentication/howto-mfa-userstates) | A state on the user: disabled, enabled or enforced. Someone with no method registers one at their next sign-in. Microsoft recommends Conditional Access policies instead | Go on until they expire |
| [Keycloak](https://www.keycloak.org/docs/latest/server_admin/) | We found no such setting in the parts of its guide we read. Its sign-in flows can depend on a user's role or attribute, and an administrator can give a user the "Configure OTP" action, which has them set one up | Not said in the parts we read |

## Decision

A user can have a requirement of their own, `mfaRequired`, set by an administrator or by a product's back end. A second factor is
required when the tenant requires it or the user does, with the same effects either way.

### The rule

- **One question, asked in one place:** does this user need a second factor here? Yes, if the tenant's `mfa` is `required` or the
  user's `mfaRequired` is true. The five places above ask it, and none of them reads the tenant's setting alone any more.
- **A user's requirement only adds.** False doesn't exempt anyone from the tenant's.
- **While it's true,** everything ADR-0021 and ADR-0027 say of a tenant's requirement holds for this user:
  - with neither an app nor a passkey, they set up an app at their next sign-in, before any session opens;
  - a session opened with a password alone ends at its next request, and `prompt=none` gets `login_required`;
  - the refresh tokens of such a sign-in get `invalid_grant`;
  - they can replace their app but not remove it, and can't remove their last passkey if they have no app.
- **Turning it on doesn't touch sessions that had a second factor.** The security stamp doesn't change.
- **Turning it off ends nothing.** The user may then remove their app or passkeys, unless the tenant requires one.
- **It outlives a reset.** `POST /users/{id}/mfa/reset` and the console's removal take away the app and the passkeys, not the
  requirement: the user sets up a new app at their next sign-in.
- **The check costs no new query.** The session's validation already reads the user's stamp with the session's row, and reads this
  with it. The token endpoint already has the user.

### Who sets it

- **The admin API** (`admin.users.manage`): `mfaRequired` on `POST /users` (false by default) and `PATCH /users/{id}`, where `null` is
  refused. Every user it returns has it. It's the user's own setting, not the result with the tenant's, so what a client reads is
  what it can write. An administrator's is `user.protected`, as for every change to them.
- **The console:**
  - The Invite page has a checkbox. For an administrator too, so a tenant can ask it of its administrators as it invites them.
  - The user's page says whether a second factor is required, and by what: the tenant, this user's setting, or both. Requiring it
    and no longer requiring it are buttons of their own, not a field of the form that saves names and the address, so saving a name
    can't change it.
  - **On another administrator,** both buttons ask for one's own password, and a code (ADR-0011, ADR-0021).
  - **On oneself,** there are no buttons: another administrator decides. Anyone may add an app to their own account at any time.
- **Users** can't set it. Their account page says that two-step sign-in is required, as it does for the tenant's.

### Data, events and texts

- **Data:** `users` gains `mfa_required`, a boolean, false by default. Erasing a user (ADR-0007) sets it back to false.
- **Events:** no new code.
  - `user.updated` has `mfa_required` in its `fields`, and `data.mfa_required` says what it now is (`true` or `false`): an auditor
    must be able to tell when a protection was lifted. ADR-0006 keeps such codes and never a personal value.
  - `user.created` has `data.mfa_required` when it's true.
  - A session refused by the requirement is recorded as today: `user.sessions_ended`, cause `mfa_required`.
- **Texts:** the user pages' texts say "required here" without naming the tenant, so they fit both. No new text to translate.

### Regression tests

- In a tenant where `mfa` is `optional`, a user with the requirement gets no session with a password alone, by any of the ways in.
  Another user of the tenant still does.
- Turned on: a session and a refresh token from a password alone are refused, and those from a sign-in with a second factor go on.
- The user can't remove their app, nor their last passkey without an app, even when the requirement arrives while they do it: it's
  decided while holding the user's row (ADR-0022).
- Turned off, or false: the tenant's requirement still holds.
- A reset leaves the requirement in place.
- The admin API refuses it for an administrator, and refuses `null`. The console asks for the password on another administrator, and
  refuses oneself.
- Saving a user's names in the console leaves it as it was.

The contract suite checks `mfaRequired` in the admin API.

## Consequences

### Positive

- A tenant can protect the accounts that matter most without asking everyone.
- A product decides from its own roles, through one generic member, and AuthServer still knows nothing about those roles.
- One question in one place: a later kind of requirement changes one method.

### Negative / costs

- **The product keeps it in step.** When someone gains or loses a sensitive role, the product's back end must say so. AuthServer
  can't notice.
- **The first sign-in still trusts the password** (ADR-0021). Whoever knows the user's password before they set up an app can set up
  their own. It matters more here, since the requirement often arrives on an account already in use. Sending the user a link to set
  a new password at the same time makes an old, leaked password useless.
- **Access tokens already issued work until they expire** (an hour by default), as with the tenant's requirement.
- **The user isn't told in advance.** They find out at their next request, when they're asked to sign in again.
- **An administrator who works alone can't change their own.** They can add an app all the same, and the tenant's `mfa` is theirs to set.

### Follow-ups

- A requirement for all of a tenant's administrators, as a third value of `mfa`. Until then, the Invite page and the user's page set
  it for each.
- `mfaRequired` for a user in the seed file, with the tenant's `mfa` (ADR-0021's follow-up).
- An email to the user when a second factor becomes required, with the other security notices (ADR-0021).
- Requiring a passkey, which resists phishing, rather than any second factor.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Three states per user, as Entra has (off, invited to set up, enforced) | The middle one lets a user in without a second factor. Whoever looks at the list can't tell who is protected |
| A "set up at next sign-in" action, done once, as Keycloak's | It says nothing about keeping it: the user could remove the app the next day, and sessions already open would go on |
| Rules on roles or groups | AuthServer has none of an app's (CLAUDE.md, rule 3). A product maps its own roles onto this setting |
| The app asks for it, with `acr_values` at sign-in | Useful, and still a follow-up of ADR-0021, but it's per sign-in to one app. A session opened for another app wouldn't have it, and an app that forgets to ask gets a password alone |
| A user's value that can also exempt them from the tenant's requirement | "Required for every user" would no longer be true, and the exceptions would be where an attacker looks |
| Ending all of the user's sessions when it's turned on | Simple, but it also signs out those who already used a second factor, for nothing. Refusing only the others is what the tenant's requirement does |
| Rolling out only the tenant's requirement for administrators | It covers a tenant's administrators, not the people a product considers sensitive. It can come on top (see Follow-ups) |
