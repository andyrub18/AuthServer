# ADR-0023: Rate limits, and one answer for every refused sign-in

- **Status:** Accepted, amended by [ADR-0024](0024-password-policy.md)
- **Date:** 2026-12-26
- **Deciders:** Project owner
- **Related:** amends [ADR-0022](0022-one-attempt-counted-at-a-time.md) (a refused account costs a hash too, and a locked one gets
  the usual answer); answers the rate limiting follow-ups of [ADR-0002](0002-server-side-sessions.md),
  [ADR-0004](0004-admin-api-and-service-clients.md), [ADR-0005](0005-token-revocation-and-introspection.md),
  [ADR-0006](0006-audit-events.md), [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md),
  [ADR-0014](0014-self-service-account-pages.md) and
  [ADR-0021](0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md); [vision](../vision.md) (roadmap step 5, follow-ups)

## Context

Lockout stops guessing on **one** account: 5 failures lock it for 5 minutes, and since ADR-0022 that holds for attempts sent at
once. Nothing looks across accounts. Nothing limits load either, although every password check costs a slow hash.

In this ADR, "email address" is what a user types, and "IP address" is where a request comes from.

### What happens today

Measured on 2026-12-26 with the real Host and PostgreSQL in a container, on a development machine busy with other work:

| What was tried | Result |
| --- | --- |
| 4 passwords on each of 240 accounts, from one IP address | All 960 were checked in 20.5 s and no account locked. That pace is about 4 million guesses a day |
| One account signing in with its right password, over 32 connections, for 8 s | 329 sign-ins and 329 session rows. Meanwhile other requests went from 4 ms to 13 ms (median), and the slowest 5% took 111 ms or more |

The sign-in page also tells which email addresses have accounts, in two ways:

- **By its text.** "Too many failed attempts" shows only for an account that exists.
- **By its time.** Only a known account's password is hashed. Median of 60 attempts each, on the same machine when idle: 74 ms for
  a known account, 8 ms for an unknown address, 7 ms for a locked account.

### What limits the choice

- AuthServer needs PostgreSQL and an SMTP relay, and nothing else (vision). Several instances may share one database.
- An app that embeds AuthServer keeps its own middleware and options (CLAUDE.md rule 4).
- The customers are businesses: a whole office often reaches the server from one IP address.
- Behind a proxy that isn't named in the settings, every user seems to come from the proxy's IP address.

### What others do

- **OWASP** wants failures counted per account rather than per source IP address, and one answer for every failure, a locked account
  included ([Authentication Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)).
- **Keycloak** gives a locked account its usual "Invalid username or password"
  ([server administration guide](https://www.keycloak.org/docs/latest/server_admin/index.html)).
- **Auth0** also counts failed logins per IP address, and answers 429
  ([Suspicious IP Throttling](https://auth0.com/docs/secure/attack-protection/suspicious-ip-throttling)).

### What .NET offers

`System.Threading.RateLimiting` is part of ASP.NET Core's shared framework, so it needs no package. Tested on 10.0.16:

- Checking a budget first and counting the failure afterwards doesn't hold for attempts sent at once: 500 of 500 got past a budget of
  100. It holds once few attempts run at the same time.
- On a token bucket, asking for **zero** permits, which its documentation suggests to see whether the budget is spent, sometimes says
  yes when one permit would be refused: 312 attempts passed a budget of 100. Reading `GetStatistics(key).CurrentAvailablePermits`
  instead let 103 through: the budget, plus the 3 other attempts already running.
- A key takes about 370 bytes, and the framework drops keys that are idle.

## Decision

AuthServer limits sign-ins, emails asked for and service clients' requests with counters in each instance's memory, and answers every
refused sign-in with the same text, after the same work.

### The limits

They are the server's settings, under `AuthServer:RateLimits`, not a tenant's:

| Setting | What it counts | Per | Default |
| --- | --- | --- | --- |
| `FailedSignInsPerIp` | Failed sign-ins: passwords and codes, whether or not the account exists | IP address, all tenants together | 100 per 15 minutes |
| `ChecksAtOncePerIp` | Password and code checks running at the same moment | IP address, all tenants together | 4, with up to 100 waiting |
| `SignInsPerEmail` | Sign-in attempts, right or wrong | tenant and typed email address, whether or not it has an account | 30 per 5 minutes |
| `EmailRequestsPerIp` | "Forgot password" and registration forms sent | IP address, all tenants together | 30 per 15 minutes |
| `RequestsPerServiceClient` | Admin API requests, and tokens asked for with client credentials | service client, once authenticated | 1,200 per minute |

- Each limit is a token bucket: it allows its number at once, then refills evenly. 100 per 15 minutes gives one more attempt every
  9 seconds.
- `Permits` and `Window` set each one (`FailedSignInsPerIp:Permits`); `ChecksAtOncePerIp` is a number. Zero turns a limit off. Values
  are validated at startup.
- **Only failures count per IP address,** so an office where everyone signs in correctly never meets that limit.
- **`SignInsPerEmail` counts successes too.** It bounds guesses on one account sent from many IP addresses, before they cost a hash,
  and the session rows that someone can add with their own password (ADR-0002).
- **An IPv6 address counts by its /64 network,** since one customer usually holds a whole one. An IPv4 address counts whole.
- **Codes get no further limit per account.** Lockout and the ceiling of 100 wrong codes in a row (ADR-0021) leave about a 0.05% chance
  of guessing one, for someone who has the password. The limits per IP address now apply as well.

### A sign-in, step by step

1. If the IP address has no failures left, refuse.
2. Wait for one of its 4 places. If 100 requests already wait, refuse. No database connection is held while waiting.
3. Look at the failures left again, with `GetStatistics`, then take one attempt from the email address's budget. If either is spent,
   refuse. **A right password is refused too.**
4. Check the password or the code as ADR-0021 and ADR-0022 say.
5. If it failed, count one failure for the IP address. Free the place.

- **The code step,** and setting up an authenticator app at sign-in, follow the same steps, without the email address's budget.
- **The password asked again,** on the account pages and in the console, takes a place and nothing more: it needs a session, and lockout
  counts it.
- **The email address's key** is a SHA-256 hash of the tenant and the normalized address, so a long input takes no more memory.
- **No IP address** (a Unix socket, for example): the limits per IP address don't apply, and the warning below is logged.

### What a refusal looks like

Every refusal is HTTP 429 with `Retry-After`.

| Where | Answer |
| --- | --- |
| Pages | The same page with one new text, in the three languages: "Too many attempts. Try again in a few minutes." The same for a known and an unknown email address |
| Token endpoint (client credentials) | JSON, `error`: `temporarily_unavailable` |
| Admin API | A problem with the code `rate_limited` |

### One answer for every failed sign-in

- **Text.** An unknown address, a wrong password, a disabled account and a **locked** account all get: "Invalid email or password. After
  several failed attempts, wait a few minutes before trying again." The advice shows every time, so it tells nothing.
- **Time.** Every failed password costs one hash. For a locked or disabled account, the hash is computed and its result ignored. For an
  unknown address, or an account without a password, it is checked against a fixed hash made at startup by Identity's hasher. Tried on a
  copy of the code: 71 ms for a known account, 68 ms for an unknown address, 66 ms for a locked account (median of 60 each).
- **Where the password was already proven,** the text "Too many failed attempts" stays: the code page, the account pages, the console.
- **A password set through an emailed link** doesn't end a lockout (ADR-0014). So the page that confirms the new password tells a
  locked user to wait a few minutes before signing in. Otherwise they would read that their new password is wrong.
- **An unconfirmed account** still hears about its confirmation link only after the right password (ADR-0014).

### Not limited, on purpose

- **Code exchange, refresh, userinfo, introspection and revocation.** Their load follows an app's users, and an app may treat a refused
  refresh as a sign-out. Client secrets are long and random, so guessing isn't the risk. A limit per client id before the client is
  authenticated would let anyone block someone else's app. This closes ADR-0005's follow-up, and the part of ADR-0004's on users'
  tokens.
- **Floods of cheap requests,** such as pages and discovery documents. The proxy or network in front handles those. The README says so.

### Audit and logs

- A refused attempt writes no `user.sign_in_failed`. Instead, a new event, `request.limited`, is written once per limit, key, tenant and
  window. Its reason is the limit (`failed_sign_ins`, `checks_at_once`, `sign_ins`, `email_requests`, `client_requests`). It keeps the
  IP address in its column, as other events do, and never the email address. A service client is its subject.
- Logs hold neither the IP address nor the email address.
- **The proxy warning.** The first time a limited request carries an `X-Forwarded-For` header that the server didn't apply, it logs a
  warning, once, that names `ForwardedHeaders:KnownProxies`. It doesn't log the address.

### Where it lives

One internal singleton in `AuthServer.AspNetCore` holds the counters. `AuthServerSignInManager`, the two email pages, the token
endpoint's client credentials branch and an endpoint filter on the admin API call it. No middleware, no app-wide option, no migration,
no package.

### Regression tests

- Each limit refuses with 429 and `Retry-After`, lets requests through again later, and does nothing when set to zero.
- Failures sent at once don't exceed the budget by more than the places. A right password is refused once the budget is spent.
- Successful sign-ins don't count per IP address. Another IP address isn't affected. Two addresses in one /64 share a budget.
- Unknown, wrong, disabled and locked get the same status and text, and each computes one hash (counted, not timed).
- A locked user who sets a password through a link is told to wait.
- One `request.limited` event per window, and no email or IP address in the logs.
- The contract suite passes with the default limits. Its busiest client sent 271 requests in 3 seconds on 2026-12-26.

## Consequences

### Positive

- Guessing across accounts from one IP address drops from about 4 million a day to about 9,700, per instance.
- The sign-in page no longer says who has an account. With closed sign-up, the default, no other page says it either.
- One account can't fill the sessions table. Past a limit, attempts no longer write an audit row each.
- The rate limiting follow-ups that earlier ADRs left are answered.

### Negative / costs

- **The counters belong to one instance.** With three instances, someone may get three times the limits, and a restart starts them again.
  Lockout stays exact, in the database, for each account.
- **People behind one IP address share its budget.** One of them, or an infected computer, can stop the others from signing in for as
  long as it keeps failing. Sessions already open keep working. A large site raises the setting.
- **A proxy that isn't named in the settings makes every user share one budget,** so 100 failures would stop all sign-ins. The warning
  and the README are the only protection.
- **Attacks from many IP addresses** get a budget for each one. Lockout and `SignInsPerEmail` still bound what one account receives.
- **Someone can keep an account's owner from signing in,** by spending the budget of their email address. Five wrong passwords do that
  already.
- **A locked user isn't told so.** With the right password they still read "Invalid email or password", with the advice to wait.
  Administrators see the lockout in the audit events.
- **Unknown addresses now cost a hash,** which only these limits make affordable. Turning the limits off brings back the load.
- **A few milliseconds still differ** between a known and an unknown address. Seeing them takes many samples, and the limits allow few.
- **Service clients must handle 429.** The admin API's documentation says so.

### Follow-ups

- **Registration still says when an email address is taken,** in tenants with open sign-up. Now it is only slower to ask: 30 per 15
  minutes. Hiding it means emailing the address's owner instead, which changes ADR-0019, so it needs its own ADR.
- "Forgot password" answers a few milliseconds later for a known address (14 ms against 5 ms, median of 10). Looking the account up
  in the background would remove that.
- NIST SP 800-63B-4 (section 3.2.2) asks to disable an authenticator after at most 100 failures in a row. Codes have that ceiling
  (ADR-0021). Passwords don't: lockout only slows guessing, to about 1,440 a day on one account. For the password policy's ADR.
- A limit on hashes for the whole server, against floods from many IP addresses.
- Remembering browsers that signed in before, so their users aren't stopped by others behind the same IP address.
- Metrics on refusals, with OpenTelemetry (ADR-0009's follow-up).

## Alternatives considered

| Option | Why not |
| --- | --- |
| ASP.NET Core's rate limiting middleware (MIT, in the framework) | It is app-wide, with one set of options that belong to the host app (rule 4). It runs before the password is checked, so it can't count failures only. OpenIddict answers some endpoints itself, without a route to attach a policy to. |
| Counters in PostgreSQL | Exact across instances and restarts. But every counted attempt, during a flood above all, becomes a write to a row that others wait for, in the database that every tenant shares. Worth another look if a deployment runs many instances. |
| Counters in Redis (`RedisRateLimiting`, MIT; Redis 8 under RSALv2, SSPLv1 or AGPLv3; Valkey, BSD 3-Clause) | Shared and fast, but one more service to run in every deployment, against the vision's "PostgreSQL and an SMTP relay". |
| `AspNetCoreRateLimit` (MIT) | A package for what the framework now does. It is middleware too, with the same problems. |
| Leave it to the proxy | It can't tell a failed sign-in, which answers 200 with a page, from any other request, and each deployment would have to set it up again. It stays the right place for floods of cheap requests. |
| Count every attempt per IP address, not only failures | Simpler, but an office signing in at 8 a.m. looks like an attack. |
| A CAPTCHA after some failures | It usually brings a third party's script and its tracking into every tenant's sign-in page, and it is hard on some users. It could be added later. |
| Show "Too many failed attempts" for unknown addresses too, after 5 attempts | It keeps the clear message. But a real lockout lives in the database and an imitated one in memory, so a restart or a second instance would tell them apart. |
| Leave the locked account's text as it is | The user knows what happens, but anyone can learn with five attempts whether an address has an account. CLAUDE.md rule 6 asks for one answer. |
