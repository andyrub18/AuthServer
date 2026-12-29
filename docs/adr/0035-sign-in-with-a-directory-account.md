# ADR-0035: Sign-in with a directory account (LDAP, Active Directory)

- **Status:** Accepted, amended by [ADR-0036](0036-what-a-directory-counts-and-the-service-accounts-password.md)
- **Date:** 2026-12-29
- **Deciders:** Project owner
- **Related:** extends [ADR-0030](0030-upstream-openid-connect-per-tenant.md) (connections, who gets in, the sign-in page) and
  follows [ADR-0031](0031-an-address-whose-provider-is-required.md) and [ADR-0034](0034-sign-in-through-a-saml-identity-provider.md);
  [ADR-0022](0022-one-attempt-counted-at-a-time.md) and [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (attempts and
  limits), [ADR-0032](0032-provisioning-users-with-scim.md) (a small protocol implementation of our own), [vision](../vision.md) (step 9)

## Context

Some customers have an Active Directory or another LDAP directory, and nothing in front of it that speaks OpenID Connect or SAML. The
vision's step 9 asks for "sign-in with a directory account". ADR-0030 settled what a connection is and who it lets in. Three things are
new:

- **The password is typed here.** With OpenID Connect and SAML, AuthServer never sees a work password. With LDAP it must: the directory
  checks a password by being given it (a "bind").
- **The server calls an address inside the customer's network,** almost always a private one, over TCP and not HTTP.
- **Guesses made here count there.** Active Directory locks an account after some wrong passwords, for Windows and everything else. In [a
  case of Microsoft's support](https://learn.microsoft.com/en-us/archive/blogs/spatdsg/account-lockouts), an application's LDAP binds over
  TLS did it. Microsoft's baseline is
  [10](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/account-lockout-threshold).
  Its count goes back to zero only after [a time without a wrong
  one](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/security-policy-settings/reset-account-lockout-counter-after),
  so slow guesses lock the account too.

### Which library

Both were read in their source on 2026-12-29, then given the same answers by a hostile server on .NET 10 and Linux. The third column is a
trial of 60 lines written for this ADR, on .NET's own `AsnReader` (the format's reader), `Socket` and `SslStream`.

| | [Novell.Directory.Ldap.NETStandard](https://github.com/dsbenghe/Novell.Directory.Ldap.NETStandard) 4.1.0 (MIT) | [System.DirectoryServices.Protocols](https://www.nuget.org/packages/System.DirectoryServices.Protocols) 10.0.16 (MIT) | A small client of our own |
| --- | --- | --- | --- |
| Needs | Nothing | OpenLDAP's native library, which our image doesn't have and can't install | Nothing |
| An answer of 1.2 MB, 200,000 levels deep | **The whole process ends** (stack overflow) | Refused | Refused before it's read |
| A server that never answers | Stops at its timeout, holding two threads | **The bind ignores its timeout:** still waiting after 15 s, with a limit of 2 s | Stops at its timeout, holding none |
| An answer that says it is 1 GB long | Allocates 1 GB | Still waiting after 15 s | Refused |
| A customer's own certificate authority | A callback | Files in a folder on the server | .NET's own check, with the certificates given |
| What a person types, in a search | Goes into a filter's text, and must be escaped | Same | Goes in as a value: there is no text to escape |
| An empty password | "Success", without a session | "Success" | Refused before the call |

**The trial worked with a real OpenLDAP 2.6.15 over TLS:** the right and the wrong password, a certificate from an unknown authority or
with another name, and `*)(objectClass=*` typed as an address, which found nobody. **No Active Directory was tried.** What this ADR says
of it comes from documentation.

### What the standards and the directories say

| | Active Directory | Others |
| --- | --- | --- |
| Id that never changes | [`objectGUID`](https://learn.microsoft.com/en-us/windows/win32/adschema/a-objectguid): "set when the object is created and cannot be changed" | [`entryUUID`](https://www.rfc-editor.org/rfc/rfc4530.html): "immutable" |
| Address | `mail`, one value | `mail`, often several values |
| Without TLS | A domain controller that requires signing [refuses](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) a password sent without encryption | Depends |
| A refused bind | Code 49, with a reason in its text, which [Keycloak reads](https://github.com/keycloak/keycloak/blob/26.8.2/federation/ldap/src/main/java/org/keycloak/storage/ldap/mappers/msad/MSADUserAccountControlStorageMapper.java): `532` and `773` for a password to change, `533` disabled, `775` locked | Code 49 |

- **An empty password** makes a bind that a directory may answer with "success" for any name. [RFC
  4513](https://www.rfc-editor.org/rfc/rfc4513.html), 6.3.1, tells clients to refuse it themselves.
- **LDAP has no word for a verified address, nor for a second factor.**

## Decision

A connection can be of a fifth kind, `ldap`. AuthServer asks for the directory's password on its own page, finds the person with a service
account, and has the directory check the password. Everything after that is ADR-0030, unchanged. The protocol's three operations are a
small client of our own.

### An LDAP connection

It has ADR-0030's name, domains, `createUsers`, `required` and enabled. `trustsSecondFactor` is refused. The rest:

| Setting | Meaning |
| --- | --- |
| Server | Host and port, one that the operator allows (below) |
| Certificates | None: the server's certificate must come from an authority that the system trusts. Else one to five authorities of the customer's own, and only they count |
| Service account | Its name, as the directory takes it, and its password, encrypted like a client secret and never shown again. It only needs to read |
| Base | Where people are searched, such as `ou=staff,dc=contoso,dc=com` |
| Directory | Active Directory, or another. It says which attribute is a person's id: `objectGUID` or `entryUUID` |
| Wrong passwords | How many go to the directory for one person before AuthServer stops: 5 at first, from 1 to 20. Below the directory's own limit |

- **The base and the directory's type can't change later:** the links would point to other people. The server can, for another controller
  of the same domain.
- **A "Test" button** on the connection's page says which step fails: the network, the certificate, the service account or the base.

### The operator allows each directory

`AuthServer:Connections:Directories` lists what the server may call: a tenant, a host and a port. It is empty at first, and the console
then doesn't offer this kind.

- **A directory needs the operator anyway:** a route, a VPN or a firewall rule. This names it once more, in the server's settings.
- **A tenant's administrator can't make the server call anything else,** nor another tenant's directory. `AllowPrivateNetworks` stays off:
  it would open the network to every tenant's OpenID Connect connections too.
- **On-premise,** it is three settings.

### Signing in

1. **The page asks for the address,** as with any connection. One in the connection's domains, or the connection's button, leads to a form
   that says whose password it wants: "Your Contoso password".
2. **That password goes to the directory alone,** and one typed under "Use a password" stays here. AuthServer never tries one in both
   places.
3. **The service account searches** the base for the typed address, in `mail`, and in `userPrincipalName` too for Active Directory. None,
   or more than one, is a refusal. An address outside the connection's domains is never searched.
4. **AuthServer binds as the person found,** with the password as typed.
5. **ADR-0030 decides who that is:** by the link (`objectGUID` or `entryUUID`), else by `mail`, when its domain is one of the
   connection's. A user name never counts as an address. With several values, the one that was typed counts.
6. **AuthServer asks for its own second factor** when the user, or the tenant, requires one.

- **An administrator links their own account** from their account page, with their password here, then the directory's.
- **`amr`** is `fed`, so a lockout here, which protects the password here, doesn't stop this sign-in.
- **A fresh sign-in** (`prompt=login`) really asks for the password again.

### Guesses

- **ADR-0023's limits apply as for a password,** per IP address and per typed address.
- **At the connection's number of wrong passwords, nothing more is sent for that person,** until 30 minutes have passed since the last
  one. The right password puts the count back to zero, as in the directory.
- **The attempt is counted before the call** and given back if the password was right or the directory didn't answer. So attempts sent at
  once, or to two servers of the installation, can't pass the number. No lock is held during the call.
- **Every refusal gets ADR-0023's one answer,** that limit included. When nobody is found or the limit is reached, a bind for nobody is
  made, so that the time tells little. When the directory can't be reached, the page says so, whatever the address.

### The client

- **Bind, search, unbind.** It writes no other operation, so it can't change a directory.
- **TLS from the first byte** (`ldaps`), with the name and the authority checked by .NET. No `StartTLS`, no unencrypted connection.
- **Bounds:** 10 seconds for a sign-in, 256 KB for a message, 2 people for a search. An answer to another request, an unknown message or a
  length in a form that LDAP forbids ends the connection.
- **Referrals to other servers are never followed.**
- **One connection for each sign-in,** closed after it.
- **Nothing the directory writes is logged,** only a result code and Active Directory's known reasons.

**This departs from `CLAUDE.md`'s rule 2 and the vision's principle 5,** which say that a library handles LDAP. The reason is the table
above: each library lets a customer's directory stop the server for every tenant. What must not be hand-made still isn't: TLS is .NET's,
the format is .NET's, and the directory checks the password. Both texts change with this ADR.

### Data and events

- **`connections`** gains the host, the port, the base, the directory's type and the number of wrong passwords. The service account's name
  and password use the client id's and secret's columns, and the check constraint covers the new kind.
- **A new table, `directory_attempts`,** tenant-owned with row-level security: the connection, the person's id there, a count and a date.
  Rows are deleted once they no longer count.
- **`user.sign_in_failed`** has `provider_refused` with a known `error`: `not_found`, `wrong_password`, `password_expired`, `disabled`,
  `locked_out`, `too_many_wrong` or `unreachable`. Never the address nor the directory's id.
- **The admin API's `/connections`** gets the kind, under the same scope. The service account's password goes in and never comes out.

### Tests

- A small fake directory in the tests, with a certificate of its own, and the hostile answers above.
- A regression test for each rule, among them: an empty password is never sent; a password goes to one place only; attempts at once stop
  at the number; a host that isn't allowed is never called; an administrator is never linked by address.
- A real OpenLDAP in a container, run in CI with the integration tests.
- **The exit test by hand:** a real Active Directory, by the project owner.

## Consequences

### Positive

- Customers with only a directory can sign in, on-premise first, with the rules, pages and events that exist.
- Wrong passwords typed here can't lock someone out of Windows, while the number is below the directory's own.
- No new package, no native library, and the image stays as it is.

### Negative / costs

- **AuthServer sees work passwords,** for the time of a request. They are never stored or logged. The README says to prefer Entra ID, AD
  FS or another provider when there is one.
- **About 250 lines of protocol code are ours to keep right.** They get tests of their own and the security review.
- **Someone who leaves the customer keeps what is open:** a session up to its maximum (a day), an app's refresh tokens up to theirs (90
  days). ADR-0030's answer was provisioning, which a directory alone can't do. The tenant shortens those limits or disables the user here.
- **Anyone who knows an address can stop its directory sign-in here** for 30 minutes, with 5 wrong passwords. Windows isn't affected.
- **The directory's word on an address is all there is,** as for SAML. Only connect one where people can't change their own `mail`.
- **People whose `mail` is empty can't be matched** to an account, even if their user name looks like an address.
- **An expired password** is refused with the common answer. People change it in Windows, not here.
- **The operator changes a setting, and restarts the server,** for each new directory.
- **When the directory is down, nobody signs in through it.** Administrators still can, with their password.

### Follow-ups

- **People who left:** asking the directory regularly about linked users, and disabling those who are gone, as SCIM does. First in line.
- Only members of a group.
- Several servers for one connection, tried in turn.
- `StartTLS`, for directories without `ldaps`.
- Proving it's you with the directory's password where a password is asked again.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Novell.Directory.Ldap.NETStandard 4.1.0 (MIT) | Keeps rule 2, and is maintained: a release in November. But one answer ends the process, which .NET can't prevent, and it would be the sign-in of every tenant. With the operator's list, only a directory that the operator allowed could do it. That is acceptable on-premise, not on a shared server. It could replace our client once fixed |
| System.DirectoryServices.Protocols (MIT) | Microsoft's own. But a bind that nothing answers holds a thread, whatever its timeout says, the image would need another base with OpenLDAP, and a customer's authority must be a file on the server |
| LdapForNet 2.7.15 (MIT) | No release since March 2022, and native code too |
| Keycloak (Apache-2.0) between AuthServer and the directory, through the `oidc` kind | Works today without any code, and Keycloak also finds out who left. But operators would run a second identity server, and set up each customer in it |
| No LDAP: ask customers for AD FS or Entra ID | The safest, since no work password is typed here. But the customers in question have neither, and the roadmap promises it |
| `AllowPrivateNetworks` instead of a list | One setting less. But on a shared server it lets every tenant's administrator reach the operator's network, at any port with LDAP |
| Try the password here first, then in the directory, in one form | Simpler to use. But a password meant for one place would be sent to the other, and each failure would count in both |
| Bind with the typed address, without a service account | One secret less, and Active Directory accepts a user name. But others need the full name of the entry, and AuthServer would learn who the person is only after the password was right, too late to count wrong ones by person |
| A limit in memory, as ADR-0023's | No table. But two servers of the installation would allow twice the number, and lock the account at the directory |
| Copy all users from the directory, as an import | Accounts would exist before anyone signs in, and leave with them. That is provisioning, with its own questions: the follow-up above starts it |
