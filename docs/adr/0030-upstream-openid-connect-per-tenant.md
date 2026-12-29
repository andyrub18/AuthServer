# ADR-0030: Sign-in through a tenant's own OpenID Connect provider

- **Status:** Accepted, amended by [ADR-0031](0031-an-address-whose-provider-is-required.md), [ADR-0034](0034-sign-in-through-a-saml-identity-provider.md) and [ADR-0035](0035-sign-in-with-a-directory-account.md)
- **Date:** 2026-12-27
- **Deciders:** Project owner
- **Related:** extends [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md) and
  [ADR-0028](0028-requiring-a-second-factor-for-one-user.md) (which sign-ins count as two factors),
  [ADR-0011](0011-administrator-takeover-safeguards.md) (console actions that ask for one's password) and
  [ADR-0006](0006-audit-events.md) (events); settles a follow-up of [ADR-0001](0001-tenancy-model.md) (external logins per tenant);
  [ADR-0019](0019-registration-sets-the-password-through-its-link.md) (nothing set before the address is proven survives),
  [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (rate limits),
  [ADR-0026](0026-passkeys.md) (a handler with options of AuthServer's own),
  [ADR-0029](0029-session-and-token-lifetimes-per-tenant.md) (lifetimes), [vision](../vision.md) (step 6)

## Context

Customers' staff already have an account at work, in Microsoft Entra ID, Google Workspace or another provider. They should sign in to a
product with it, and the customer's IT should decide who can. The vision's step 6 asks for "Entra ID, Google, generic; routing by email
domain; linking rules", per tenant.

- **A tenant is a full boundary** (ADR-0001). A provider that one tenant trusts can only ever sign in that tenant's users.
- **Tenant administrators set it up,** and on a shared server they're customers. The provider's address, which AuthServer calls, is
  something a customer types.
- **AuthServer can run inside a host app** that has a sign-in of its own, perhaps with the same library.
- **Identity's `user_logins` can't be used as it is:** its key is unique for the whole server (ADR-0001's follow-up).

### Which library

Both were read in their source on 2026-12-27.

| | ASP.NET Core's `OpenIdConnectHandler` 10.0.16 (MIT) | OpenIddict's client 7.10.1 (Apache-2.0) |
| --- | --- | --- |
| Where providers are set | An options object, given to the handler's constructor | One set of options for the whole app |
| Name | Any | One fixed scheme, `OpenIddict.Client.AspNetCore` |
| Next to a host app that uses the same library | Apart: nothing has to be registered | Shared: one set of providers, addresses and keys |
| Checks `iss` in the provider's answer (RFC 9207) | No, but its event lets AuthServer do it | Yes |
| ID token received from the token endpoint | Issuer, audience, dates and nonce checked. An unsigned one is accepted, as OpenID Connect allows over TLS | Same, and always signed |
| Logs | At Debug, the state and the cookies. A provider's error text, which can quote an address | Through a logger that AuthServer could replace |

**A spike** ran the first one with the real server, with another AuthServer tenant as the provider:

- Two tenants with two providers worked side by side. The app had no new scheme and no new options.
- An answer sent twice, opened in another browser, or naming another issuer was refused.
- A call to a loopback address was refused at the moment of connecting, after the name was resolved. The other private ranges are the
  same check, with more addresses.

### What the providers say about their users

Read in their documentation on 2026-12-27. The rows on Entra's `amr`, `prompt` and `oid` come from search extracts of it.

| | Entra ID ([claims](https://learn.microsoft.com/en-us/entra/identity-platform/id-token-claims-reference), [optional claims](https://learn.microsoft.com/en-us/entra/identity-platform/optional-claims-reference)) | Google ([reference](https://developers.google.com/identity/openid-connect/reference)) |
| --- | --- | --- |
| Who the user is | `oid`: never changes, the same for every app of a directory, needs the `profile` scope. `sub` differs for each app | `sub` |
| Email address | "Never use it for authorization": it can change, and isn't guaranteed. No `email_verified`. Optional `xms_edov` says whether the domain's owner is verified | `email_verified`. Google answers for an address only when it's a Gmail one, or when `hd` (the Workspace domain) is present |
| Second factor | `amr` contains `mfa`, when the app asks for that optional claim | `amr` on request |
| Asking again | `prompt=login` | Not documented: only `none`, `consent`, `select_account` |

### What others do

- **[Keycloak](https://www.keycloak.org/docs/latest/server_admin/index.html)** (26.8): at a first sign-in, an existing account with the
  same address is linked only after the person confirms by email or signs in to it. It calls automatic linking "a potential security
  hole". An organization's domains route to its provider, with no check described that the organization owns them.
- **Auth0:** the typed address's domain
  [picks the provider](https://auth0.com/docs/authenticate/login/auth0-universal-login/identifier-first). It
  [never links by address](https://auth0.com/docs/manage-users/user-accounts/user-account-linking) by itself.
- **WorkOS:** domains are [proven with a DNS record](https://workos.com/docs/user-management/domain-verification) before they route.
- **[RFC 9700](https://www.rfc-editor.org/rfc/rfc9700.html), 2.1:** a client of several providers must defend against one provider's
  answer being passed off as another's.

## Decision

A tenant can have connections to OpenID Connect providers. A connection signs in the tenant's users whose address is in one of its
domains, or who are already linked to it. ASP.NET Core's handler speaks the protocol, created by AuthServer for each request with that
connection's options.

### A connection

| Setting | Meaning |
| --- | --- |
| Kind | `entra`, `google` or `oidc` |
| Name | On the button: "Continue with Contoso" |
| Issuer | Entra: built from the directory's id, never `common` or `organizations`, which take anyone's account. Google: fixed. Generic: an `https` address |
| Client id and secret | From the app the customer registers at the provider. The secret is encrypted with Data Protection and never shown again |
| Domains | The addresses this provider answers for, as `contoso.com`. Exact matches only. A domain belongs to one connection of the tenant |
| `createUsers` | Off by default. On: someone without an account gets one at their first sign-in |
| `required` | Off by default. On: users of its domains can sign in only this way |
| `trustsSecondFactor` | Off by default. On: a second factor that the provider states counts here |
| Enabled | Off: its button goes, and its answers are refused |

- **No proof that the customer owns a domain.** A connection reaches its own tenant's users only, whose addresses the same
  administrators can already change.
- **Kind and issuer can't change later:** the links would then point to other people. A new connection is made instead.

### Which user it is

1. **By the link,** if there is one: the connection and the provider's id for the person (`oid` for Entra, `sub` otherwise). Their
   address doesn't matter any more.
2. **Else by the address, when it counts:**
   - its domain is one of the connection's;
   - Google: `email_verified` is true, and `hd` is one of the connection's domains;
   - generic: `email_verified` is true;
   - Entra: the directory's own word is enough, unless `xms_edov` is false.
3. **A user with that address is linked and signed in.** The address is then confirmed. An invited user becomes active, and their
   invitation stops working. A user who could already sign in gets an email that says so (a new message, `external_login_added`).
   **If the address wasn't confirmed before,** the account's password, passkeys, authenticator app and sessions go. Whoever set them
   never proved the address, and must not keep a way in (ADR-0019).
4. **An administrator is never linked this way.** They link their own account from their account page, after typing their password (and
   a code). A connection added by mistake or by a thief can't open the console.
5. **Nobody with that address:** with `createUsers`, a user is created with the address and the names. Otherwise the answer is "There is
   no account for you here. Ask your administrator."

- **A disabled user is refused.** A lockout or a blocked password isn't looked at: both protect the password (ADR-0026).
- **Names and addresses aren't updated** at later sign-ins. That is provisioning's job (step 7).
- **`active` now means** a user with a password or a link.

### The sign-in page

- **A tenant without a connection sees no change.**
- **With one, the page asks for the address first,** and shows a button for each connection, and passkeys. An address in a connection's
  domains goes to the provider. Any other goes on to the password.
- **What the page does depends on the domain alone,** never on whether the address has an account.
- **"Use a password" always stays,** for administrators and for a provider that is down.
- **The address isn't passed on** (`login_hint`): it would be in a URL, which rule 7 of `CLAUDE.md` forbids.
- **When an app asks for a fresh sign-in** (`prompt=login`, `max_age`), the provider gets `prompt=login`. Google,
  which doesn't document it, gets `select_account`.
- **`auth_time`** stays the moment AuthServer opened the session, so ADR-0029's maximums count from there.

### `required`

- **A password, a passkey and "forgot password" are refused** to users of the connection's domains, with the answers those pages already
  give. It counts from the next sign-in.
- **Administrators are exempt,** so that a broken connection never locks a tenant out.

### Second factor

- **By default AuthServer asks for its own,** as after a password: when the user has one, or when the tenant or the user requires one.
- **With `trustsSecondFactor`,** the step is skipped when the ID token's `amr` contains `mfa`. If it doesn't, AuthServer asks. So a
  provider that says nothing never weakens a requirement.
- **The session's `amr`** is `fed`, Entra's value for a federated sign-in, with `mfa` when a second factor was proven, there or here.

### The protocol

- **Code flow with PKCE,** a nonce, and the answer in the query. Scopes: `openid profile email`. For the generic kind, the user info
  endpoint is read too.
- **Each connection has its own return address:** `/t/{slug}/connect/upstream/{id}/callback`. With the state bound to the tenant and the
  connection, and `iss` checked when the provider sends it, that is RFC 9700's defense.
- **The provider's tokens aren't kept.**
- **What a provider publishes** (its addresses and keys) is kept in memory for each connection, and read again when a key is unknown.
- **The handler gets no logger.** AuthServer logs the connection's id and a kind of failure, never the provider's text.
- **Limits:** a refused answer counts for its IP address, as a refused passkey (ADR-0023), and never toward a lockout.

### Calls to the provider

- **One HTTP client for all of them:** `https` only, no redirects, 10 seconds, 1 MB.
- **Private and local addresses are refused,** checked on the resolved address when connecting. Otherwise a customer could make the
  server call the operator's internal network.
- **`AuthServer:Connections:AllowPrivateNetworks`** (off by default) lifts that, for a server on-premise whose provider is internal.

### Who manages it

- **The console,** a new "Sign-in providers" page. Creating, changing or deleting a connection asks for one's password (ADR-0011).
- **The admin API:** `GET/POST/PATCH/DELETE /connections`, under a new scope, `admin.connections.manage`. No existing client gets it.
- **The account page** lists the user's links. An administrator adds or removes theirs there. The console's user page can remove one,
  which ends the user's sessions and refresh tokens.
- **Deleting a connection** deletes its links and keeps the users. "Forgot password" then lets them in, once they set a password.

### Data

Three tenant-owned tables with row-level security: `connections`, `connection_domains` (a domain once per tenant) and `external_logins`
(connection, subject, user, dates; a subject once per connection, a connection once per user). Identity's `user_logins` stays unused,
which changes the vision's *Proposed* row for external logins.

### Events

| Action | Recorded when |
| --- | --- |
| `connection.created`, `connection.updated`, `connection.deleted` | An administrator or a service client did it. `data` names the settings changed, never the secret |
| `user.external_login_added`, `user.external_login_removed` | A link was made or removed, with the connection's id |
| `user.signed_in` | Its `data` gains `connection_id` |
| `user.sign_in_failed` | New reasons: `provider_refused`, `email_not_trusted`, `no_account`, `administrator_not_linked`, `provider_required` |

No event holds the provider's id for the person.

### Tests

- Another tenant of the test server is the provider, as in the spike. A small fake provider gives the answers AuthServer never would:
  `xms_edov`, `hd`, a false `email_verified`, a wrong issuer, audience, nonce or signature.
- A regression test for each refusal and each rule above. Among them: an address outside the domains never links; an administrator never
  links by address; a password set before the address was proven stops working; one tenant's connection never signs in another's
  users; a private address is never called.
- **The exit test is by hand,** with a real Entra directory and a real Google Workspace. The facts taken from search extracts are
  checked there too, with the exact issuer of a directory.

## Consequences

### Positive

- Staff sign in with the account they have, and a customer's IT sets it up without the operator.
- Most users of such a tenant never have a password here to steal.
- A host app's own sign-in isn't touched, whichever library it uses.

### Negative / costs

- **A tenant's provider can sign in as any of its users in those domains,** administrators apart. That is what trusting it means. The
  console says so.
- **Someone who leaves the customer keeps what is open:** a session up to its maximum (a day), and an app's refresh tokens up to theirs
  (90 days). Until provisioning (step 7), the tenant shortens those limits or disables the user here.
- **People type their address twice** when they aren't signed in at the provider.
- **A fresh sign-in is the provider's to do.** Google may answer from its open session, and AuthServer can't tell.
- **Users without a password** can't use the account pages that ask for it: a new address, a passkey, an authenticator app.
- **A generic provider that doesn't send `email_verified`** can only sign in users who are already linked.
- **Client secrets expire** at the provider (Entra's do), and sign-in stops that day.
- **One package more,** `Microsoft.AspNetCore.Authentication.OpenIdConnect`. It saves the protocol, which AuthServer never writes itself.
- **OpenIddict no longer does all the protocol work.** It still issues and validates every token of AuthServer's own.

### Follow-ups

- Proving it's you through the provider where the password is asked again (ADR-0011's step 6), for users without one.
- Signing out at the provider too, and hearing of a sign-out there (back-channel logout).
- A certificate or a federated credential instead of a client secret, and a warning before a secret expires.
- Checking the provider's `auth_time` when an app asks for a fresh sign-in.
- Groups passed on as identity data (M7), with provisioning.
- Connections in the seed file. An HTTP proxy for calls to providers.
- Ending the sessions a connection opened when it's disabled or deleted.

## Alternatives considered

| Option | Why not |
| --- | --- |
| OpenIddict's client | Stricter by default, and already our protocol library. But it has one set of options and one scheme name per app: next to a host app that uses it to sign in, each would see the other's providers. Replacing its services per tenant, as for the server, would replace the host app's |
| `AddOpenIdConnect`, a scheme per connection | Schemes are app-wide and set at startup. Connections come and go in a table, for each tenant |
| Ask for the password or an emailed link before linking, as Keycloak does | Safer where anyone can claim an address. Here the tenant's administrator has named the domains the provider answers for, and an invited user has no password to ask for |
| Link administrators by address too | One wrong connection, or one leaked admin API secret, would open the console |
| Never link: an administrator links each user | Safest, and nobody would do it for 300 people |
| Trust any address the provider marks as verified, without domains | Anyone with a Google account could claim an address verified years ago, and Entra marks none |
| Create users by default | Tenants are invitation-only by default (step 2). The same should hold here |
| Prove each domain with a DNS record, as WorkOS does | Needed where one organization could claim another's users. Here it would protect nobody, and on-premise domains may not be public |
| Always trust the provider's second factor | An administrator would assert something that nothing checks, and a tenant's `mfa` could mean nothing |
| Keep one page with the address and the password | People would type their work password into AuthServer before being sent to the provider |
| `sub` as Entra's id for the person | It changes when the customer registers the app again, and every link would break |
| Identity's `user_logins`, with a new key | It has no dates and no link to the connection's row. A table of our own, as for passkeys, has both |
