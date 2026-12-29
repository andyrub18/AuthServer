# ADR-0034: Sign-in through a tenant's SAML identity provider

- **Status:** Accepted
- **Date:** 2026-12-28
- **Deciders:** Project owner
- **Related:** extends [ADR-0030](0030-upstream-openid-connect-per-tenant.md) (connections, who gets in, the sign-in page) and
  follows [ADR-0031](0031-an-address-whose-provider-is-required.md);
  [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (rate limits),
  [ADR-0029](0029-session-and-token-lifetimes-per-tenant.md) (lifetimes), [ADR-0006](0006-audit-events.md) (events),
  [ADR-0001](0001-tenancy-model.md) (row-level security), [vision](../vision.md) (step 8)

## Context

Some customers' identity providers speak only SAML 2.0, or their IT only allows it. The vision's step 8 asks for sign-in through them.
ADR-0030 already settled what a connection is, who it lets in, and what the sign-in page does. What is new is the protocol.

- **The answer comes through the browser,** as a signed XML document posted from the provider's site. There is no call from server to
  server, and no secret.
- **"No protocol or crypto code of our own"** (`CLAUDE.md`, rule 2). The vision says that libraries handle SAML.
- **AuthServer can run inside a host app,** so a library must work without registering a scheme, options or services.

### What a service provider must check

The [SAML profiles](https://docs.oasis-open.org/security/saml/v2.0/saml-profiles-2.0-os.pdf) (4.1.4.3 and 4.1.4.5) say that it MUST
verify the signature, and, in the signed confirmation: the `Recipient`, the end of its validity, and `InResponseTo`, the request it
answers. It MUST also refuse an answer used before.

### Which library

Both open source ones were read in their source on 2026-12-28. A spike then gave each the same 34 answers, good and hostile, on .NET 10.

| | [ITfoxtec.Identity.Saml2](https://github.com/ITfoxtec/ITfoxtec.Identity.Saml2) 4.23.1 (BSD-3-Clause) | [Sustainsys.Saml2](https://github.com/Sustainsys/Saml2) 2.12.0 (MIT) |
| --- | --- | --- |
| Built for | .NET 10 and 11 | .NET 8, with IdentityModel 5.7 unless pinned higher |
| Works for one request, with nothing registered | Yes: plain objects | Yes, below its ASP.NET Core handler |
| Forged or changed answers, four kinds of signature wrapping, external entities | Refused | Refused |
| SHA-1 | The signature refused, but a SHA-1 digest inside a SHA-256 signature accepted | Both refused |
| No audience, an expired confirmation, two assertions, a DTD | Refused | **Accepted** |
| Another `Recipient`, or a signed `InResponseTo` of another request | **Accepted:** left to the caller | **Accepted** |
| Another issuer inside the assertion, a confirmation that isn't `bearer`, no request at all | **Accepted:** left to the caller | Refused |
| Used before | Left to the caller, or a cache that it gives | A cache in memory, for one server |
| Writes personal data | Logs nothing | Logs the user's id through a logger that can be replaced, and puts the whole answer in its exceptions |

Two more results of the spike:

- **A 700 KB message, 100,000 levels deep, took ITfoxtec 10 seconds to refuse.** A limit on depth, applied first, refuses even a larger
  one in 8 ms.
- **In Firefox 162, the provider's post carried only a `SameSite=None` cookie.** AuthServer's session cookie, which is `Lax`, was
  missing. It was there again after a redirect to an address of our own.

### What the providers send

Read in their documentation on 2026-12-28.

| | Entra ID ([protocol](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol), [claims](https://learn.microsoft.com/en-us/entra/identity-platform/saml-claims-customization)) | Google ([custom SAML app](https://support.google.com/a/answer/6087519)) | Keycloak ([source](https://github.com/keycloak/keycloak/blob/main/services/src/main/java/org/keycloak/broker/saml/SAMLEndpoint.java) as a service provider) |
| --- | --- | --- | --- |
| Who the user is | NameID, whose source the customer picks. `objectidentifier`, the directory's own id, is in both of Microsoft's samples | NameID, the main address by default | Reads the NameID, or an attribute that the administrator names |
| What is signed | The assertion for most apps, the response, or both | The assertion, or the whole response on request | Takes either |
| Second factor | The attribute `authnmethodsreferences` contains `multipleauthn` | Not documented | Not read |
| Asking again (`ForceAuthn`) | Honored | Not documented | Offered |
| Signing certificate | Three years, replaced by hand | Downloaded by hand | Typed, or read from the provider's metadata address |

SAML has no word for "this address was verified".

## Decision

A connection can be of a fourth kind, `saml`. ITfoxtec.Identity.Saml2 writes the request, reads the answer and verifies its signature,
AuthServer compares the signed answer with what it asked for, and everything after that is ADR-0030, unchanged.

### A SAML connection

It has ADR-0030's name, domains, `createUsers`, `required`, `trustsSecondFactor` and enabled. Instead of a client id and a secret:

| Setting | Meaning |
| --- | --- |
| Issuer | The provider's entity id, exactly as it writes it. It names the provider and is never called, so it needn't be `https` |
| Sign-in address | Where the browser is sent. `https` |
| Certificates | One to five, each with an RSA key of 2048 bits or more. Several at once, so that a new one can be added before the provider uses it |
| Subject attribute | Empty: the NameID says who the user is. Otherwise the name of the attribute that does |

- **The provider's metadata document fills in the first three,** pasted in the console or sent to the admin API. They can also be typed.
- **AuthServer never calls the provider.** So an internal AD FS works, and nothing a customer types makes the server call anywhere.
- **Kind, issuer and subject attribute can't change later:** the links would then point to other people.
- **A certificate's dates aren't checked.** Trust comes from the administrator who gave it, not from its issuer. The console shows the
  end date and warns 30 days ahead.

### What the customer registers at the provider

Each connection has its own, under `/t/{slug}/connect/upstream/{id}`:

- `/metadata`: AuthServer's metadata document. This address is also AuthServer's entity id for the connection. One id per connection
  means that an answer meant for one is refused by every other, even when one AD FS signs for both.
- `/acs`: where the provider posts its answer.

### Which user it is

ADR-0030's rules, with this for SAML:

- **The provider's id for the person** is the NameID or the subject attribute. A `transient` NameID, new at each sign-in, is refused.
- **The address** comes from the first of these that is present: `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`,
  `email`, `mail`, `urn:oid:0.9.2342.19200300.100.1.3`, or a NameID whose format is an email address. Names have similar short lists. The
  README gives them, and every provider above lets the customer choose the names it sends.
- **It counts when its domain is one of the connection's.** SAML can't say more, so the provider's word is enough, as for Entra. The
  console says: only connect a provider where people can't change their own address.
- **A second factor** counts, with `trustsSecondFactor`, when `authnmethodsreferences` contains `multipleauthn`, or when the
  authentication context is `https://refeds.org/profile/mfa`.

### The protocol

- **The request** goes by redirect, unsigned. It names nobody and asks for no NameID format. A fresh sign-in sets `ForceAuthn`.
- **The answer** comes by post. The assertion, the response or both must be signed, with RSA and SHA-256 or better, digests
  included. The response must name its issuer, which SAML leaves optional, as the library and Keycloak require.
- **Before any XML is read:** the rate limit (ADR-0023), 256 KB at most, and a cookie that proves this browser asked. Then no DTD, and 64
  levels at most.
- **AuthServer's own checks,** on the assertion that the library verified: its issuer, a `bearer` confirmation, its `Recipient`, its
  `InResponseTo` and its end. Nothing is taken from the unsigned part of an answer, except that it reports a failure.
- **An answer works once.** The request's id is stored when it signs someone in, and a second use is refused, on any server of the
  installation.
- **Only answers to a request are taken.** One that the provider starts by itself, from a tile on its portal, is refused.
- **Encrypted assertions are refused,** with a log line that says so.

This is how rule 2 is read here: parsing, signatures and formats are the library's, and AuthServer compares values, as it already
does for OpenID Connect's `iss`.

### Coming back to the browser's session

1. **Leaving,** AuthServer sets a cookie for this journey: `SameSite=None`, `Secure`, `HttpOnly`, 15 minutes, under the connection's path.
   It holds the request's id and what ADR-0030 keeps in its `state`, protected for that tenant and connection.
2. **The post** to `/acs` is checked in full. What it said goes into a second protected cookie, `Lax`, for one minute.
3. **A redirect** leads to ADR-0030's `/callback`, where the session cookie is back. The same code then signs in, or links an
   administrator's own account.

### Managing it, data and events

- **The console's "Sign-in providers" pages** and **the admin API's `/connections`** get the new kind, under the same scope and the same
  password question. The admin API answers with the certificates' thumbprints and end dates, and the two addresses above.
- **`connections`** gains the sign-in address, the certificates and the subject attribute. Its client id and secret become optional, and
  a check constraint says which kind needs what.
- **A new table, `answered_requests`,** tenant-owned with row-level security: a request's id and when it can be forgotten. Rows past that
  are deleted when the next one is written.
- **No new event.** `user.sign_in_failed` keeps `provider_refused`, with SAML's status code when it's a known one.

### The library

- **Only the core package,** without its MVC one. It's used in one class.
- **CI fails on a package that NuGet marks as deprecated.** ITfoxtec fixed security flaws three times in the last two months. It marked
  the older versions as deprecated but published no advisory, so today's vulnerability check says nothing about them.

### Tests

- A small fake provider signs answers with keys made in memory: the spike's 34 answers, each with its expected result.
- A regression test for each check above, and for: an answer used twice, from another browser, of another connection or tenant; a
  deep or large message; an administrator linking their own account through the redirect.
- **The exit test:** a real Keycloak in a container, run once by hand and not in CI. Then a real Entra directory, by the project owner.

## Consequences

### Positive

- Customers whose provider speaks only SAML can sign in, with the rules, pages and events that already exist.
- No secret to keep or to expire, and no call out of the server.
- An answer stolen on its way is useless without the browser that asked for it.

### Negative / costs

- **Certificates are replaced by hand.** When a provider changes its certificate and nobody added the new one here, its users can't sign
  in until someone does. Administrators still can, with their password.
- **A NameID can be an address,** as Google's is by default. Someone who later gets that address gets that account. The README says which
  id to pick for each provider, and to prefer the `entra` and `google` kinds, which don't have this problem.
- **The provider's word on an address is all there is.** Where people can edit their own address at the provider, one could take a
  colleague's account at their first sign-in, administrators apart.
- **Sign-in from the provider's portal doesn't work** unless the customer points the tile at the app's own address.
- **Providers that require a signed request or encrypt their answers** must turn that off for this connection.
- **The provider's own end of session** (`SessionNotOnOrAfter`), which SAML says a service provider should respect, isn't read. The
  tenant's lifetimes decide (ADR-0029), as for OpenID Connect.
- **One more package,** with Microsoft's SAML and WCF packages under it, kept up by a small company. Its license asks for its
  notice in what we distribute, so the image gets a file of third-party notices.
- **A cookie that travels across sites,** for 15 minutes, on one connection's path.

### Follow-ups

- Reading the certificates from the provider's metadata address, kept up to date.
- Signed requests and encrypted assertions, with a key for each tenant.
- An answer that the provider started, turned into a normal request.
- Signing out at the provider too, together with ADR-0030's.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Sustainsys.Saml2 2.12.0 (MIT) | Better known, and stricter on SHA-1 and issuers. But it accepts an expired confirmation, a missing audience and several assertions, which AuthServer would have to catch too. It's built for .NET 8 and an older IdentityModel, and keeps used answers in one server's memory |
| [Rsk.Saml](https://www.identityserver.com/products/saml2p) 12.1.0 or [ComponentSpace](https://www.componentspace.com/saml-for-asp-net-core) 6.3.0 (commercial licenses) | Each product that embeds AuthServer (Apache-2.0) would have to buy one |
| Microsoft.IdentityModel.Tokens.Saml alone (MIT) | It reads assertions only. The request, the response and its signature would be protocol code of our own |
| Keycloak (Apache-2.0) between AuthServer and the provider, through the `oidc` kind | It works today without any code, and stays an answer for a customer who needs encryption. But operators would run a second identity server, and set up each customer in it |
| Read the provider's metadata address from the start | It would replace certificates by itself. But Google documents only a download, an internal AD FS can't be reached, and the server would call one more address that a customer types. It can be added without changing what is stored |
| Accept answers that the provider starts | Customers like their portal's tiles. But nothing ties such an answer to a browser that asked: someone could sign a victim in to the wrong account |
| Ask for a `persistent` NameID | Entra would then send an id made for this app, which never moves to someone else. But [AD FS refuses](https://docs.zivver.com/en/admin/sso/troubleshooting/error-urn-msis7070.html) a request whose format its rules don't produce |
| Always take the NameID | Simpler, but Entra's stable id is an attribute, and Keycloak offers the same choice |
| Sign in directly in the post | One redirect less. But the browser doesn't send the session cookie there, so an administrator couldn't link their account |
| Keep the journey in `RelayState` | SAML limits it to 80 bytes, and it doesn't prove which browser asked |
