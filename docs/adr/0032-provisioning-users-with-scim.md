# ADR-0032: A tenant's directory provisions its users with SCIM 2.0

- **Status:** Accepted, amended by [ADR-0033](0033-links-to-an-address-that-a-directory-set.md)
- **Date:** 2026-12-28
- **Deciders:** Project owner
- **Related:** extends [ADR-0004](0004-admin-api-and-service-clients.md) (service clients, admin scopes, administrators left alone) and
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (changing and erasing users);
  [ADR-0030](0030-upstream-openid-connect-per-tenant.md) (sign-in through the same directory; its leavers were left to this step),
  [ADR-0031](0031-an-address-whose-provider-is-required.md) (addresses changed by the organization),
  [ADR-0019](0019-registration-sets-the-password-through-its-link.md) (no password before the address is proven),
  [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (a service client's budget),
  [ADR-0006](0006-audit-events.md) (events), [vision](../vision.md) (step 7)

## Context

Since step 6, a customer's staff sign in with their work account. Two things still take a person: creating them here, and above all
stopping them. Someone who leaves the customer keeps an open session up to a day and refresh tokens up to 90 days, unless an
administrator thinks of disabling them. The vision's step 7 is SCIM 2.0 ([RFC 7643](https://www.rfc-editor.org/rfc/rfc7643.html),
[RFC 7644](https://www.rfc-editor.org/rfc/rfc7644.html)), the standard by which a directory creates, changes and disables users in other
systems. Its exit test: "Entra ID provisions and deprovisions users".

- **A tenant is a full boundary** (ADR-0001). A directory reaches one tenant's users only.
- **Whoever holds the directory's secret can change users,** so the safeguards of the admin API apply: it leaves administrators alone.
- **AuthServer can run inside a host app.** Nothing app-wide may be registered.

### What the directories do

Read on 2026-12-28: Microsoft's pages in their source
([SCIM endpoint](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/use-scim-to-provision-users-and-groups),
[known issues](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/application-provisioning-config-problem-scim-compatibility),
[how provisioning works](https://learn.microsoft.com/en-us/entra/identity/app-provisioning/how-provisioning-works)), and Okta's
([guide](https://developer.okta.com/docs/api/openapi/okta-scim/guides/scim-20/),
[FAQ](https://developer.okta.com/docs/concepts/scim/faqs/),
[preparation](https://developer.okta.com/docs/guides/scim-provisioning-integration-prepare/main/)).

| | Entra ID, an app of the customer's own | Okta, an app of the customer's own |
| --- | --- | --- |
| Signs in with | OAuth client credentials: token endpoint, client id, secret, and no field for a scope. Or a long-lived token | Authorization code, Basic, or a fixed `Authorization` header. No client credentials |
| Finds a user | `GET /Users?filter=userName eq "…"`. Operators: `eq` and `and` | The same |
| Changes a user | `PATCH`, with `Add` and `Replace` capitalized, and by default `active` as the text `"False"` | `PUT` of the whole user |
| A leaver | `active` becomes false. `DELETE` follows 30 days after their deletion in Entra | `active` becomes false. Never `DELETE` |
| Sends by default | `userName` = user principal name, `emails[type eq "work"]` = mail, `externalId` = mail nickname, names, `active`, and more | `userName`, names, `emails`, and a random `password` even when it isn't synchronized |
| Groups | Optional | Optional |
| How often | About every 40 minutes | On each change |

In Entra, the user principal name looks like an email address, but it can differ from the person's mail.

### What others do

- **[Keycloak](https://www.keycloak.org/2026/04/scim-as-experimental-feature)** (experimental in 26.6,
  [supported in 26.8](https://www.keycloak.org/2026/10/keycloak-2680-released)): `/realms/{realm}/scim/v2`, all the realm's users, called
  by a service account with client credentials. Its user name and email are two attributes. Its manual's chapter wasn't read.
- **[Auth0](https://auth0.com/docs/authenticate/protocols/scim/configure-inbound-scim):** an address and a fixed token for each connection,
  two tokens at most so that one can be replaced. `active: false` blocks the user, ends their sessions and revokes their refresh tokens.
  Passwords sent by the directory aren't used.

### Which library

| | License | State on 2026-12-28 |
| --- | --- | --- |
| `SimpleIdServer.Scim` 7.0.1 | Apache-2.0 | Maintained. Brings its own store and API layer |
| `Rsk.AspNetCore.Scim` 9.3.1 | Commercial | Maintained |
| `ScimSlim` 0.0.3 | MIT | New, made for home servers |
| Microsoft's [reference code](https://github.com/AzureAD/SCIMReferenceCode) | MIT | A sample: "no guarantee of it being actively maintained or supported" |

### Two of our rules

- **"No protocol or crypto code of our own"** protects tokens and passwords. SCIM is neither: it's a REST API with a JSON format fixed by
  a standard. OpenIddict still issues and validates its tokens.
- **"No email address in URLs"** can't hold here. RFC 7644 (7.5.2) asks clients to send personal filters by `POST`, but Entra and Okta
  send `userName` in the query, and nothing else works with them.

## Decision

Each tenant has a SCIM 2.0 endpoint for users at `/t/{slug}/scim/v2`, written by us on top of the same Core services as the admin API. A
service client of the tenant calls it, with client credentials and a scope of its own.

### Who calls it

- **A service client with a new admin scope, `admin.scim.manage`.** It's validated as the admin API's tokens are, and opens nothing else
  there. As for every admin scope, only the console or a seed file gives it, and the admin API can't touch a client that holds it.
- **A token request without a scope** gets `admin.scim.manage` when the client holds it, since Entra can't ask for one. RFC 6749 (3.3) allows a
  default. The client's other scopes are never given this way.
- **The budget** is the service client's own (1,200 requests a minute by default), with 429 and `Retry-After`.
- **Entra ID works with this. Okta doesn't yet:** it needs a long-lived token, a follow-up.

### What it speaks

| Part | Answer |
| --- | --- |
| `POST`, `GET`, `PUT`, `PATCH`, `DELETE` on `/Users` and `/Users/{id}` | Yes |
| `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | Yes, with the same token |
| Filters | `eq`, joined by `and`, on `id`, `userName`, `externalId` and the email address. Any other: 400 `invalidFilter` |
| Pages | `startIndex` and `count`, at most 200 users |
| `attributes`, `excludedAttributes` | Yes |
| `/Groups`, `/Bulk`, `/Me`, `/.search`, sorting, ETags | No, and `/ServiceProviderConfig` says so where it has a flag |

- **As lenient as the directories need:** `op` and attribute names in any case, `"True"` and `"False"` as text, `application/json` too.
- **An attribute that AuthServer doesn't keep is ignored,** not refused: Entra sends job titles and phone numbers by default.
- **A bad value is refused** with 400 and a message that says which attribute, never its value.
- **A `PATCH` is worked out and checked whole before anything is saved.** A wrong operation changes nothing.

### What a user is made of

| SCIM | AuthServer |
| --- | --- |
| `id` | The user's id, their `sub` |
| `userName` | Kept as sent, unique in the tenant whatever its case. For a user that no directory manages: their email address |
| `externalId` | Kept as sent, shown only to the client that sent it |
| `emails` | One address: the primary one, else the work one, else the first. Without any, `userName` if it's an email address |
| `name.givenName`, `name.familyName` | First and last names. `displayName` is made from them and not kept |
| `preferredLanguage` | The user's language, when it's a language tag |
| `active` | Whether the user isn't disabled |
| `password`, `groups`, `roles` and the rest | Ignored, never kept |

### What the directory's changes do

- **Creating a user** gives them no password and sends no email. Their address counts as unproven. They come in through the tenant's
  provider, which proves it (ADR-0030), or through an invitation that an administrator or a back end sends.
- **An address or a `userName` that is taken** answers 409 `uniqueness`. A directory finds existing users with its filter first.
- **`active: false` disables the user:** their sessions and refresh tokens end at once. Access tokens already issued work until they expire (an hour by default).
- **`active: true` enables only a user that the directory disabled.** One disabled by an administrator or a back end stays disabled, and the
  answer says `active: false`. When one of them disables a user that the directory had disabled, it counts as theirs.
- **A new address** follows ADR-0007: unproven, the sessions end, and the old address is told. The next sign-in through the provider
  proves it.
- **`DELETE` erases the user** (ADR-0007). The id stays taken, and the address and `userName` are free again, as RFC 7644 asks.
- **An administrator is never changed:** 403, as in the admin API. They can be read.

### Which users a directory manages

- **It reads all the tenant's users,** as `admin.users.read` does.
- **A user is managed by the client that creates or first changes them.** Another client's change is then refused with 403: two directories
  that disagree on `active` would defeat its purpose.
- **Deleting the client keeps its users.** The next directory to change one takes them over, by the same `userName`.
- **The console** shows both addresses to copy, for SCIM and for tokens, on the page of a client that holds the scope. A user's page says
  which client manages them, and whether it disabled them.

### Data

One tenant-owned table with row-level security, `directory_links`: the user (once), the client (empty once it's deleted), `user_name`
(unique in the tenant), `external_id`, whether the directory disabled the user, and dates. Erasing a user deletes it.

### Events and logs

- **The existing events,** with the service client as their actor: `user.created`, `user.updated`, `user.disabled`, `user.enabled`,
  `user.deleted`. `fields` gains `user_name`, `external_id` and `directory`, never a value.
- **AuthServer never logs the query** of a SCIM request. ASP.NET Core's own request log does at `Information`: the standalone server keeps it
  at `Warning`. The README tells operators to leave the query out of a proxy's log, and embedding apps to do the same.

### Tests

- **The exact requests** from Microsoft's and Okta's documentation, both of Entra's `PATCH` forms included, in the integration tests and in
  the contract suite.
- **A regression test for each rule above.** Among them: a disabled user's session and refresh token stop at once; the directory never
  enables someone an administrator disabled; an administrator is never changed; one tenant's client never sees another's users; a
  refused `PATCH` changes nothing; no log holds a filter.
- **The exit test is by hand,** with a real Entra directory: create, change, disable, enable, delete. Checked there too: that "Test
  Connection" passes without `/Groups`, and how Entra sends the client's secret.

## Consequences

### Positive

- Someone who leaves the customer is out within Entra's cycle, about 40 minutes, without anyone here thinking of it.
- `createUsers` can stay off on the connection: only the people the customer assigned get in.
- No new kind of secret. Client credentials, revocation, budgets and the audit of a service client already exist.
- No new package.

### Negative / costs

- **An administrator who leaves isn't disabled by the directory.** Another administrator does it in the console. The README says so, and
  Entra shows the refused change in its provisioning log.
- **Email addresses are in the URLs** of the directory's requests. We can keep them out of our own logs only.
- **Okta's customers wait** for a long-lived token.
- **A mistake in the directory reaches here:** unassigning everyone disables everyone. Enabling them again undoes that. A `DELETE` can't be
  undone.
- **A user whose `userName` isn't their address, and who already exists here,** answers 409 until the customer also matches on the email
  address in Entra. The README shows how.
- **What an administrator changes on a managed user** may be overwritten at the directory's next change.
- **We maintain the filter and `PATCH` parsing** ourselves. Both stay small, because what they accept is small.

### Follow-ups

- **Groups** (M7), with an ADR of their own: whether AuthServer keeps them, and how an app gets them without them becoming permissions.
- **A long-lived token** for Okta and others: hashed, with an end date, and two at once so that one can be replaced.
- Entra's workload identity federation, instead of a client secret.
- Linking a user to the provider by the directory's own id for them, instead of by address.
- `externalId` in the admin API. Cursor paging ([RFC 9865](https://www.rfc-editor.org/rfc/rfc9865.html)).

## Alternatives considered

| Option | Why not |
| --- | --- |
| `SimpleIdServer.Scim` (Apache-2.0) | Its store and API layer would stand beside our users, sessions and rules, and every rule above would be written against it. What it saves is the parsing |
| `Rsk.AspNetCore.Scim` (commercial) | Every product that embeds AuthServer would need the license |
| Copy Microsoft's reference code (MIT) | A sample without support, which we'd then maintain, for more than we need |
| Groups now | The exit test doesn't need them, Entra makes them optional, and M7 isn't decided. Users without groups already close the leavers' gap |
| A long-lived token, now or instead | A fixed secret sent with each request. RFC 7644 (7.4) wants tokens with a limited lifetime, and Microsoft no longer accepts them for new gallery apps. Worth it once a customer has Okta |
| An endpoint for each connection, as Auth0 has | A directory without sign-in through it would need a connection anyway, and the client already says which directory is calling |
| `userName` is always the email address | Every customer whose user principal names differ from their mail would have to change Entra's mapping, or get addresses that receive nothing |
| Trust the directory's address as proven | Whoever holds the secret could then take over an account by changing its address. The provider proves it at the next sign-in |
| Send an invitation to each new user | Most sign in through the provider and need none. A first cycle would send hundreds |
| `DELETE` only disables | The person's data would stay after their employer deleted them, and RFC 7644 wants their `userName` free again |
| Let the directory disable administrators | A leaked secret could lock every administrator out of the tenant. The admin API has the same rule |
| `active: true` always enables | An account that an administrator closed after an attack would open again at the directory's next change |
| Refuse filters on personal data, as RFC 7644 suggests | Neither Entra nor Okta could find a user |
