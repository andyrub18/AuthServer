# ADR-0010: Seeding and tenants' own changes; the readiness check

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Project owner
- **Related:** amends [ADR-0009](0009-container-image-and-seeding.md); [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md)
  (erased users), [ADR-0004](0004-admin-api-and-service-clients.md) (admin API), [ADR-0001](0001-tenancy-model.md) (row-level
  security)

## Context

ADR-0009 applies a seed file at every start: what's missing is created, and what exists is left as it is. Its security review
(2026-12-15) looked at what a tenant's own administrators and back ends can do between two starts, through the console or the
admin API. It found three ways for one tenant to stop the whole server's next start:

1. **A seeded client was checked again at every start** against the tenant's current API scopes. Changing a scope's API, or
   deleting a scope a seeded client had named, made that check fail. This is fixed within ADR-0009, which says a found item "is
   left as it is, whatever the file says": an existing client is now found before anything is checked against the database.
2. **A seeded user was found by email address only.** A user whose address an administrator had changed wasn't found, and their
   own id then counted as taken. This is also fixed within ADR-0009: an id held by a user of the same tenant, not erased, isn't
   one of the cases ADR-0009 lists as stopping startup, so the user is now found by it.
3. **An id held by an erased user stops startup**, as ADR-0009 decided: "A user's given id that is already taken, by an erased
   user (ADR-0007) or by a user in another tenant, stops startup (`user.id_taken`)." A product's back end with
   `admin.users.manage` may erase any user who isn't an administrator (ADR-0007). So when a seed file gives a user a fixed id,
   the tenant's back end can erase that user, and the server's next start then fails for every tenant until an operator takes the
   user out of the file. Running instances keep serving; new replicas, rollouts and restarts after a crash don't start. This needs
   a decision.

The review found a second effect with the same cause: what's missing is created, whoever removed it. A client deleted, an API
scope deleted or a user erased while the file still lists it comes back at the next start, with the file's secret and data. For an
erased user, that undoes an erasure, which ADR-0007 made for personal data. ADR-0009 doesn't address deletion.

Separately, ADR-0009 says `/health/ready` checks "that the database answers (`CanConnectAsync`)". The check was built in
`AuthServer.AspNetCore`, so that an app embedding AuthServer can reuse it (`AddAuthServerDatabase`). That library doesn't reference
EF Core: persistence sits behind Core's stores, such as `ITenantStore`. So the check reads through the store instead. That departs
from the accepted ADR, so it's recorded here.

## Decision

An id held by an erased user of the same tenant leaves that user erased, with a warning, instead of stopping startup. Items deleted
while the file lists them still come back, as the README warns. The readiness check reads the operators' tenant through the
tenant store.

- **How seeding finds a user,** in this order:
  1. by email address, in the tenant;
  2. by the given id, among the tenant's users;
  3. by the given id, among the tenant's erased users (`IUserErasureStore.IsErasedAsync`). It looks past the erased-users filter
     by name, so the tenant's filter and row-level security still apply.
- **An erased user stays erased.** Their id is never reused (ADR-0007), and no new user is created for that entry. The start goes
  on. A log line at Warning level names the user by id and tenant, and asks for the entry to be taken out of the file. The user
  counts among the items left as they were.
- **Another tenant's id still stops startup.** A given id held by a user of another tenant, erased or not, stops startup with
  `user.id_taken`. That's a mistake in the file, and only an operator can fix it.
- **Deleted items still come back.** A client, an API scope, or a user without a given id, deleted while the file still lists it,
  is created again at the next start with the file's data. A user without a given id gets a new id. The README says so, and how to
  avoid it: take an item out of the file before deleting it, and replace a leaked secret rather than deleting the client.
- **The readiness check** reads the operators' tenant through `ITenantStore`. It's healthy when the tenant exists, and unhealthy
  when it doesn't or the read fails within five seconds. This replaces ADR-0009's `CanConnectAsync`.
- Nothing else in ADR-0009 changes.

## Consequences

### Positive

- A tenant's administrators and back ends can't stop the whole server's next start through anything the console or the admin API
  allows: changes to scopes and clients, a changed address, an erased user.
- An erased user stays erased, even when the seed file gave them an id.
- The readiness check shows more than an open connection. It shows that the schema is there, that the server's role can read it
  under row-level security, and that startup created the operators' tenant. It stays in the library an embedding app uses,
  with no EF Core reference.

### Negative / costs

- **A user erased by mistake can't come back through the file:** their id is spent. An entry without the id, or with a new one,
  makes a new account. That's ADR-0007's rule: ids are never reused.
- **A deleted client, scope or user without a given id still comes back from the file.** Operators must take items out of the
  file before deleting them. At startup, the only signs that one came back are its "created" log line and its audit event
  (actor `system`).
- **A seed file can keep stale entries:** apart from the warning, the start goes on.
- **`IUserErasureStore` gains a member,** so a store of one's own must implement it.
- **An id taken first by another tenant still stops startup.** A tenant's back end could create a user with an id published in a
  seed file before that file is applied. Once the seeded user exists, they're found by their id, so this is possible only before
  the first start that creates them.

### Follow-ups

- **If items coming back proves a problem:** remember what seeding created, in a tenant-owned table of keys, so that an item
  deleted since isn't made again unless the file asks for it anew. That needs a migration, and a way to seed an item again on
  purpose.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Keep ADR-0009's rule: an erased user's id stops startup | A tenant's back end could stop the whole server's next start, for every tenant, by erasing one seeded user. |
| Skip every taken id with a warning, another tenant's too | A mistake in the file, such as an id copied from another tenant, would go unnoticed at startup. The missing user would then fail a consumer's test, far from the cause. Only an erasure in the same tenant is that tenant's own doing. |
| Create the erased user again, with a new id | Breaks the fixed id the file promised, since a consumer's fixture expects that `sub`. It also undoes the erasure. |
| Restore the erased user under their id | Their data is wiped, and ADR-0007 never gives an erased user's id to anyone again. |
| Remember what seeding created, now | It would stop every item from coming back, but it needs a new table, a migration and a way to seed again on purpose. The README's rule covers the cases for now; it's a follow-up if needed. |
| Readiness with `CanConnectAsync`, as ADR-0009 wrote | Either the check would leave the library an embedding app uses, or that library would reference EF Core. And an open connection doesn't show that the schema is there, or that the role can read it. |
| EF Core's health checks package (MIT) | ADR-0009 already rejected it: a package for one call. |
