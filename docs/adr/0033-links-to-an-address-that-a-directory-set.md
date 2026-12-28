# ADR-0033: Links to an address that a directory set

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** Project owner
- **Related:** amends [ADR-0032](0032-provisioning-users-with-scim.md) (what a directory's secret can do) and
  [ADR-0014](0014-self-service-account-pages.md) (forgot password, a new confirmation link);
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (addresses changed through the admin API),
  [ADR-0019](0019-registration-sets-the-password-through-its-link.md) (a link that reaches an address proves it),
  [ADR-0030](0030-upstream-openid-connect-per-tenant.md) and [ADR-0031](0031-an-address-whose-provider-is-required.md) (sign-in through the
  tenant's provider); ADR-0032's security review

## Context

ADR-0032 lets a directory set a user's address, and counts it as unproven. It gives the reason: trusting it, "whoever holds the secret
could then take over an account by changing its address". It also says that a user whom a directory creates comes in through the tenant's
provider, or through an invitation that an administrator or a back end sends.

The security review showed that neither holds. Checked by running it on 2026-12-28, with a leaked `admin.scim.manage` secret and public pages
alone:

1. The secret's holder changes a user's address to one of theirs.
2. They ask for "forgot password" with it. For an unproven address, that link both proves the address and sets a password (ADR-0014).
3. They sign in, as that user, with the same `sub` for every app.

- **It works on a user of a `required` provider too:** the new address takes them out of its domains.
- **An authenticator app stops it** at the second step. Administrators are safe, since a directory never changes them.
- **A created user** gets in the same way, without an invitation.
- **Forgot password isn't the only link.** Someone with an unproven address who signs in with their password, their passkey or their provider gets a
  confirmation link, at that address (ADR-0014). So the user's own next sign-in would send the thief the proof they lack, and forgot
  password then works.

An address changed through the admin API has the same effect, and ADR-0007 accepted it: `admin.users.manage` is a product's own back end.
A directory's secret is kept by a customer, in another company's console.

ADR-0032 also says that Entra has no field for a scope. Microsoft's page describes two forms, and the newer one has such a field. Nothing depends on
it: a token request works with the scope or without.

## Decision

**A user whom a directory manages gets no link that they ask for themselves while nobody has proven their address.** An
administrator or a back end sends it, or the tenant's provider proves the address.

- **Who it's about:** a user with a directory link (ADR-0032) whose address isn't confirmed. No new data. It includes the few who registered
  themselves, never used their link, and were then taken over by a directory.
- **Forgot password** sends nothing, with the answer it always gives.
- **A sign-in that finds the address unproven** (a password, a passkey or a provider) sends no confirmation link. The page says that their
  organization changed their address, and to ask their administrator. They've just proven who they are, so it tells no one else anything.
- **What stays:** the links that an administrator sends in the console, or a back end through the admin API; a provider's sign-in, which
  proves the address (ADR-0030); and forgot password once the address is proven.
- **One place decides:** `ActionTokenService.MayRequestAsync`, which every link that a user asks for goes through already.
- **The console's user page** says, on such a user, that they can't ask for a link themselves.
- **Tests:** the takeover above, step by step, for a user with a password, one of a `required` provider and one that the directory created; the
  confirmation link after a password, a passkey and a provider; that an administrator's link and the provider still work.

## Consequences

### Positive

- A leaked secret no longer opens an account by itself. ADR-0032's reasons hold.
- `required` holds against a directory too, without a rule of its own.
- No new table, column or setting.

### Negative / costs

- **A tenant with a directory and without a provider needs its administrators more:** an invitation that expired, and each address that
  the directory changes, wait for a link that one of them sends. With a provider, as most will have, nothing changes.
- **What the secret still allows:** creating, disabling, renaming and erasing users, administrators apart.
- **An insider is still a risk.** Someone who holds the secret and also has an account at the tenant's provider can move a user's address to their own, and be
  linked to that user when they sign in, unless the user is already linked to that provider. The user loses their password and their
  authenticator app (ADR-0030). A proven old address gets an email. We accept it: whoever runs the provider can sign in as these users
  anyway.
- **A back end that invites every new user by itself** lets in whom the directory creates. The README says so.

### Follow-ups

- The same question for `admin.users.manage`, if a product ever gives that scope to someone else.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Accept it, as ADR-0007 does for the admin API | The least work, and nothing changes for tenants without a provider. But the secret would be worth every account but the administrators', in a place that neither AuthServer nor the product controls |
| Stop forgot password only | The user's next sign-in would send the confirmation link to the thief, and then forgot password works |
| Refuse a directory's change to a proven address | People change names. Entra would retry and fail at each cycle until someone changed the address here by hand |
| Keep the old address until the new one is proven | Safest for the user, who could go on signing in. But the directory would read back the old address and send the change again, or we'd show it one that isn't in use; and each change needs a pending state with rules of its own |
| Refuse only an address outside the provider's domains | Protects tenants with a provider alone, and not a user who isn't linked there yet |
| Ask the old address to approve | It may be gone, which is often why it changes |
