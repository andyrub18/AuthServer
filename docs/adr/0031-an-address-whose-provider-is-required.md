# ADR-0031: A required provider and a user's own address

- **Status:** Accepted
- **Date:** 2026-12-27
- **Deciders:** Project owner
- **Related:** amends [ADR-0030](0030-upstream-openid-connect-per-tenant.md) (`required`) and
  [ADR-0014](0014-self-service-account-pages.md) (changing one's own address); [vision](../vision.md) (ADR-0030's security review)

## Context

A connection's `required` makes its provider the only way in for users of its domains (ADR-0030). Which users those are depends on the
domain of their address here, as it is at each sign-in.

A user can change that address themselves (ADR-0014): they type their password, then use the link sent to the new address. ADR-0030 says
nothing of the two together. Its security review (2026-12-27) found where that leads:

1. Bob had a password before the customer's IT made its provider required.
2. He signs in through the provider, and changes his address here to a personal one, with that old password.
3. His address is no longer in the connection's domains. His password, his passkeys and "forgot password" work again.
4. The customer's IT disables his work account. He still gets in here.

**Who is concerned.** Only users who have a password and whose provider was made required later. Users who came through the provider have
no password, and the page asks for one. An administrator can already disable Bob here, but has no reason to think that it's needed.

**What Keycloak does.** A user managed by an organization can only have an address in the domains of their own provider
([`OrganizationMemberValidator`](https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/organization/validator/OrganizationMemberValidator.java),
read on 2026-12-27).

## Decision

While a provider is a user's only way in, they can't change their address themselves. An administrator can, in the console or through
the admin API, as today.

- **The same rule decides:** `ConnectionService.IsOnlyWayInAsync`, so administrators keep the page.
- **Checked twice:** when the link is asked for, and again when it's used. A link sent before the provider became required then changes
  nothing.
- **The page says why,** instead of showing its form: "Your organization manages your address. Ask your administrator to change it." The
  text is in the three languages. A link that comes too late gets the answer of every link that no longer works.
- **Nothing is recorded** for this refusal: no password was checked and nothing changed.

## Consequences

### Positive

- `required` holds until an administrator lifts it. Nothing a user does on their account page gets them out of it.

### Negative / costs

- A user whose name changes asks an administrator, even for another address of the same organization.
- A user who already left the domain, before this rule, isn't found. The audit events show it (`user.email_changed`).

### Follow-ups

- Addresses updated by the organization itself, with provisioning (step 7).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Allow it, as today | Whoever leaves the customer can have prepared a way back in, and nothing shows it to the customer's IT |
| Allow another address in the same connection's domains, as Keycloak does | Closes the gap too. But the new address is then different from the one at the provider, which nothing here checks, and it needs a second rule when the link is used. Easy to add if users ask for it |
| Allow it, and keep the provider required for whoever is linked to it | The rule would depend on the link, not on the domain. Users who aren't linked yet would still get out |
| Remove the password of every user of the domains when `required` is turned on | Closes the gap at its root. But turning it off again, after a mistake or when the provider is down for days, would leave everyone without a password |
