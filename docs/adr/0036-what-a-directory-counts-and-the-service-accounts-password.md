# ADR-0036: What a directory counts, and the service account's password

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Project owner
- **Related:** amends [ADR-0035](0035-sign-in-with-a-directory-account.md) (guesses, the service account);
  [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md) (limits per IP address),
  [ADR-0030](0030-upstream-openid-connect-per-tenant.md) (`admin.connections.manage`); ADR-0035's security review

## Context

ADR-0035 promises that wrong passwords typed here can't lock someone out of Windows, while a connection's number of wrong passwords is below
the directory's own. The security review of 2026-12-29 read the code against that promise, and found three gaps in the ADR itself. The
other findings are fixed, and needed no decision.

1. **A slow answer isn't counted.** ADR-0035 gives an attempt back when "the directory didn't answer". But a directory that takes more than our
   10 seconds has the password all the same, and may count it. While a directory is that slow, the number doesn't hold.
2. **The service account's own password isn't counted.** Each sign-in starts with the service account's bind. Once someone changes its password in
   the directory and not here, every sign-in sends a wrong one. Anyone can start a sign-in, for any address in the connection's domains, and
   ADR-0023 doesn't count it as a failure, since the directory "can't be reached". So a stranger can keep that account locked, along with
   whatever else uses it.
3. **The service account's password follows the server.** The host, the port and the certificates can change without typing the password again. The
   next sign-in then sends the stored one to the new server. Whoever may change connections, without knowing that password, could have it
   sent to another server that the operator allows, or, by replacing the certificates, to someone who intercepts the network.

## Decision

**What the directory may have counted counts here too, the service account's password included, and that password is typed again when the
place it goes to changes.**

### A person's attempt

- **From the moment their bind starts, the attempt counts,** whether or not an answer comes in time.
- **It is given back** when the password was right, when it was right but expired, and when the directory says that it didn't check it (LDAP's
  result codes 51, `busy`, and 52, `unavailable`).
- **A failure before that bind** (network, certificate, service account, search) still counts nothing for them, since nothing of theirs was sent.

### The service account

- **Its refusals are counted for each connection,** in `directory_attempts`, under a name that can't be a person's id. No migration.
- **At the connection's number of wrong passwords, the directory isn't called** until 30 minutes have passed since the last refusal. Sign-ins say that
  it can't be reached, as they do today. The event's `error` stays `unreachable`, and the log says why.
- **An accepted bind puts the count back to zero,** and so does a new account name or password, from the console or the admin API.
- **Counted after the answer while all is well,** or a busy morning's right passwords would hold each other up. Once one was refused, the next ones
  are counted before they're sent, as a person's are.
- **The "Test" button** follows the same count, and says so: "The directory refused the service account too often. Type its password again,
  or wait."

### Where the password goes

- **A change of host, port or certificates needs `accountPassword` in the same change,** in the console and the admin API. Without it: a
  validation error that names the field, and nothing changes. The same value sent again isn't a change.
- **Everything else** (name, domains, rules, the number, turning it on or off) doesn't need it.

### Tests

- A directory that answers after 10 seconds, more times than the number: no more passwords reach it than that.
- `busy` and `unavailable` are given back.
- A service account refused more times than the number: the directory isn't called again; a new password, or 30 minutes, opens it.
- Many sign-ins at once with a right service account: none is held up.
- Each of the three settings, changed without the password and with it, in the console and the admin API.

## Consequences

### Positive

- ADR-0035's promise holds when the directory is slow, and for the service account.
- A stolen `admin.connections.manage` secret, or an administrator's session, no longer gives the service account's password away.
- No new table, column or setting.

### Negative / costs

- **A directory that hangs on people's binds stops them for 30 minutes.** After five sign-ins without an answer, even the right password waits,
  though the directory works again.
- **A service account put right in the directory, and not here, can wait up to 30 minutes** before sign-ins work again. Typing its password here
  ends the wait.
- **A few more refusals than the number** can reach the directory for the service account: those already on their way when the first one is refused.
- **Replacing an authority's certificate needs the service account's password,** which the person who does it may have to ask for.
- **People's own passwords still follow the server.** Whoever may change connections can type a password of their own along with a new server, and what
  people type then goes there. The operator's list is what limits it, and the network's safety. ADR-0030 already lets that person sign in as
  any user of the tenant, administrators apart.
- **Whoever may change connections can still guess at a colleague's account,** by naming it as the service account with one password after
  another: each change starts the count again. The directory's own lockout stops them, and that locks the colleague out. Each change leaves
  an event.

### Follow-ups

- An email to administrators when the service account is refused, with the other security notices (ADR-0021).

## Alternatives considered

| Option | Why not |
| --- | --- |
| Leave the three as they are, and say so in the README | No code. Active Directory is rarely that slow, and administrators are trusted. But the second needs only a changed password and a stranger, and it can lock an account that other systems use |
| Wait longer for a person's answer | Fewer attempts in doubt. But a limit is needed anyway, and each one waiting holds a place (ADR-0023) and a connection |
| Go on waiting in the background, then count what the answer says | Exact. But work left running after the page has answered is lost when the server restarts, and holds connections to a directory that is already struggling |
| Turn the connection off when the service account is refused | Nothing more is ever sent. But one refusal, such as an account locked for a few minutes by something else, would stop every sign-in until an administrator comes |
| Count the service account's refusals for the whole tenant, whatever changes | Would also slow someone who guesses through the admin API. But one connection's wrong password would stop the tenant's others, and typing the right one wouldn't help. It only stops someone who can already sign in as any user here |
| Ask for the password at every change of a connection | One rule, easier to explain. But renaming a button or adding a domain would need a secret that nobody at hand may know |
| Refuse to change the host and the port, as for the base | The server couldn't be swapped. But the certificates must be replaced when their authority ends, and a new domain controller would mean a new connection, without the users' links |
