# ADR-0014: Self-service account pages

- **Status:** Accepted, amended by ADR-0015, ADR-0019, ADR-0031 and ADR-0033
- **Date:** 2026-12-16
- **Deciders:** Project owner
- **Related:** [ADR-0002](0002-server-side-sessions.md) (sessions; its follow-up on `RefreshSignInAsync`),
  [ADR-0003](0003-stored-action-tokens.md) (emailed links; its follow-ups on "forgot password" and a new confirmation link),
  [ADR-0004](0004-admin-api-and-service-clients.md) (resets and invitations; its follow-up on "forgot password"),
  [ADR-0006](0006-audit-events.md) (the audit catalog, which this extends), [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md)
  (address changes by administrators), [ADR-0011](0011-administrator-takeover-safeguards.md) (the old address's notice; its
  follow-up on the account page), [ADR-0013](0013-when-a-link-email-cannot-be-sent.md) (failed link emails; amended here),
  [vision](../vision.md), section 6 ("Accounts" rows for step 3) and "Follow-ups"

## Context

Today a user who forgets their password, whose confirmation link expired or never came, or who needs a new email address, depends
on someone else: a tenant administrator in the console, or a product's back end through the admin API. Every product that uses
AuthServer needs these flows, so the vision lists them in step 3: "Forgot password; changing one's own password and email" and
"Resending the confirmation email, for an expired link".

They answer several open follow-ups:

| Follow-up | From |
| --- | --- |
| "Forgot password", with links built from `PublicOrigin` | ADR-0003, ADR-0004 |
| Resending the confirmation email, for an expired link | ADR-0003 |
| The account page tells the old address when users change their own | ADR-0011 |
| A way to ask for a new verification link, so registration can answer a link that wasn't sent | ADR-0013 |
| Override `RefreshSignInAsync` before anything keeps a browser signed in across a stamp change | ADR-0002 |

What exists:

- **The account page** (`/Auth`, "Your account") shows the user's name, address and sessions, with "Sign out everywhere".
- **One page uses every link** (`Account/Action`): its GET shows what the link does, its POST uses it.
- **Three purposes** with their lifetimes: `EmailVerification` (1 day), `Invitation` (7 days), `PasswordReset` (1 hour). A purpose
  fixes its actions. A new link voids the user's earlier unused link of the same purpose (ADR-0003). The console offers the links
  that fit an account (`LinksFor`): an invited user or an unverified address gets the invitation, which verifies the address and
  sets a password (ADR-0004's rule for accounts registered by someone else).
- **The sign-in page** says "Confirm your email address before signing in" only when the password is right, so the message can't
  tell which addresses have accounts.

The constraints:

- CLAUDE.md rule 6: the same answer for every sign-in failure and for "forgot password". A password or email change updates the
  security stamp, which ends sessions and refuses refresh tokens.
- Rule 7: no address, link or mail server's answer in logs. ADR-0013: a page that answers an anonymous request answers a failed
  email exactly as an unknown address.
- Rate limiting comes in step 5. There's no durable queue or outbox. The SMTP sender keeps MailKit's default timeout, two minutes
  per step.

Found while drafting this ADR, on 2026-12-16:

- **Unconfirmed accounts' wrong passwords aren't counted.** Identity 10.0's `SignInManager` refuses an unconfirmed account
  (`NotAllowed`) before it checks the password or the lockout. The sign-in page then checks the password with
  `UserManager.CheckPasswordAsync`, which counts nothing.
  - A spike on a copy of `main` (`ac50af3`): eight wrong passwords, then the right one, still got "Confirm your email address".
    The account was never locked.
  - So anyone can guess the password of an unconfirmed account without limit, and the page says when a guess is right. That
    covers accounts that registered and never confirmed, and accounts whose address an administrator changed.
  - This ADR sends a new confirmation link after that check, so the check must count.
- **Sign-in time differs for unknown addresses.** Identity's `PasswordSignInAsync` returns at once for an unknown name, but hashes
  the password for a known one. Sending an email during a "forgot password" request would add a mail server's round trip, only
  for known addresses: a much larger difference.

## Decision

Users get three self-service flows, all through ADR-0003's stored links:

- "Forgot your password?", which always gives the same answer and sends its email in the background;
- a new confirmation link, sent by the sign-in page once the password is right;
- changing one's own password and email address, each asking for the current password. A password change keeps this browser
  signed in and ends every other session. A new address is verified before it replaces the old one, and the old address is told.

### Pages

| Page | Who may open it | Linked from |
| --- | --- | --- |
| `Account/ForgotPassword` | anyone | the sign-in page: "Forgot your password?" |
| `Account/ChangePassword` | a signed-in user (`SignedInPolicy`) | the account page |
| `Account/ChangeEmail` | a signed-in user (`SignedInPolicy`) | the account page |

They live in the Auth area like the others, under `/t/{slug}/Auth`. The sign-in, Action and Register pages change too, as below.
Text is English until step 4. Every POST keeps antiforgery.

### Forgot password

- **One answer.** The form asks for an email address. Every POST with a well-formed address gets the same page: "If an account
  uses this address, we've sent it a link to set a new password. The link works for 1 hour." That holds for an address with no
  account, an erased or disabled user, a request held back by the interval (below), a full queue, and an email that fails later.
- **The lookup** uses Identity's normalized address, in the current tenant only. A disabled user gets nothing, since their links
  don't work. A locked-out account gets its link, and its lockout runs out on its own.
- **Which link**, by account state, following the console's `LinksFor`:

  | Account | Link | Why |
  | --- | --- | --- |
  | Active, verified address | `PasswordReset` (`set_password`) | The usual reset |
  | Active, unverified address | `Invitation` (`verify_email`, `set_password`) | The link reaching the address proves it. A plain reset would leave the user unable to sign in |
  | Invited (no password yet) | `Invitation` | A lost or expired invitation |

  Every link asked for on this page lasts `PasswordResetLifetime` (1 hour by default), whatever its purpose. An anonymous request
  doesn't make a week-long invitation. These links name no client to return to.
- **The address:** the link goes to the account's current address, as every link does. Changing that address is what ADR-0011's
  checks guard. This page sends nothing to an address the account doesn't have.
- **Sending in the background.** The request finds the user, checks the interval, and issues the link, which is database work only.
  It then puts the email on an in-memory queue and answers. A hosted service, registered by `AddAuthServer`, sends it through
  `IEmailSender`, in a DI scope of its own for each email.
  - So the answer's time doesn't include the mail server, which would be the clearest sign of a known address. A slow mail server
    doesn't hold anonymous requests either.
  - The queue is a bounded channel (`System.Threading.Channels`, in the BCL) of 1,000 emails. When it's full, the link is deleted,
    and a Warning is logged with the user's id.
  - A failed send is logged as ADR-0013 says (user id, purpose, exception type), and its link is deleted (below).
  - The link is built from `PublicOrigin` before it's queued, or in Development from the request, as today.
  - When the server stops, it sends what's queued for as long as the host's shutdown timeout allows. The rest is lost, and the
    user asks again.
- **What's left:** issuing a link writes rows only for known addresses. That takes a few milliseconds, less than the sign-in page's
  password hash already differs by. Both wait for step 5's decision on enumeration (follow-ups).
- **Audit:** `user.link_issued`, with actor `anonymous`, since nobody proved who they are. An address with no account records
  nothing: there's no subject, and nothing typed is stored (ADR-0006).

### A new confirmation link, from the sign-in page

- **Sent once the password is right.** When the password is right for an account whose address isn't confirmed, and the account
  isn't disabled or locked out, the sign-in page sends a new `EmailVerification` link. It then answers: "Confirm your email address
  before signing in. We've sent you a new link." Keycloak sends its verification email the same way when an unverified user signs
  in.
- **Within the interval:** no email, and today's answer: "Confirm your email address before signing in. The link is in the email
  we sent you."
- **A failed send:** "Confirm your email address before signing in. We couldn't send a new link: try again in a few minutes."
  Only someone who typed the right password sees it, so it tells nothing about which accounts exist.
- **Sent during the request:** the password is already proven, so the time tells nothing the answer doesn't.
- **Wrong passwords count first.** An unconfirmed account's wrong passwords count toward lockout, as everyone else's do:
  - the lockout is checked before the password;
  - a wrong password goes through `UserManager.AccessFailedAsync`, and the right one through `ResetAccessFailedCountAsync`;
  - the attempt that locks the account records `user.locked_out`.

  This fixes today's behavior. It lands in its own change, before the rest of this ADR.
- **No form for an address alone.** Nothing sends a confirmation link to an address without its password. A user who also lost
  the password uses "Forgot your password?", whose invitation link verifies the address too.

### Changing one's password

- **The form:** `Account/ChangePassword` asks for the current password, the new password, and the new one again.
- **The current password** is checked with `SignInManager.CheckPasswordSignInAsync(lockoutOnFailure: true)`, like ADR-0011's check,
  so a stolen session can't guess it without limit.
  - A refusal records `user.reauthentication_failed` (`action`: `change_password`, no `target`), and `user.locked_out` when it
    locks the account.
  - The answers: "That isn't your current password." when it's wrong, and "Too many failed attempts. Try again in a few minutes."
    when the account is locked.
- **The new password:** `UserManager.ChangePasswordAsync` runs Identity's validators, then saves the hash and a new security stamp
  in one update. A refused password shows Identity's descriptions, which name the rule, never the password.
- **Sessions:**
  - Every other session ends, and every grant and token of the user is revoked, as `SessionService.EndAllAsync` does. The cause
    is `password_changed`, and `count` is the sessions ended.
  - This browser stays signed in. Its cookie is issued again with the new stamp, in the same session (`sid` unchanged), by
    overriding `AuthServerSignInManager.RefreshSignInAsync` as ADR-0002's follow-up asks.
  - Apps signed in through this browser can't refresh their tokens, since the stamp changed. Their next authorization request
    goes through without a password, since the session lives on.
- **Audit:** `user.password_changed`.
- **No email** tells the address that the password changed. That waits for step 4's notification templates (follow-ups).

### Changing one's email address

- **The form:** `Account/ChangeEmail` asks for the new address and the current password, checked as above (`action`:
  `change_email`).
- **The same address** as now (compared in Identity's normalized form) gets "That's already your address."
- **Any other address** gets an `EmailChange` link, sent during the request. The answer: "We've sent a link to the new address.
  Your address changes when you open it." Until then the address stays the old one, for sign-in, links and tokens.
- **No check yet that the address is free.** Whether another account has the new address isn't checked at this point: the answer
  would tell a signed-in user which addresses have accounts in the tenant. The link checks it when it's used. Only the person who
  holds that address then learns it, and they know already.
- **The link:**
  - a new purpose, `EmailChange`, with a new action, `change_email`;
  - its lifetime is `EmailChangeLifetime`, 1 day by default;
  - `auth.action_tokens` gains a nullable column, `new_email`, for the pending address. It's set only on these links, and
    cleared when the link is used;
  - a newer email change voids the earlier one (ADR-0003). A password change voids it too, through the stamp.
- **Using it** goes through the Action page, as for every link. Its GET shows "Make (the new address) your account's address", and
  its POST uses the link:
  - It's refused when another account of the tenant has the address by then: "This address is used by another account."
  - Otherwise one update sets the email and the user name to the new address (`UserManager.SetEmailAsync`, `SetUserNameAsync`),
    marks it confirmed (the link reached it), and saves a new security stamp.
  - Then, with no cancellation token, as ADR-0011 does: every session ends (cause `email_changed`); the old address gets
    ADR-0011's `EmailChangedNotice` if it was verified (no new address, no link, best effort); and `user.email_changed` is
    recorded, with `notice` in its `data`.
  - The page says the address changed and offers to sign in.
- **Administrators** may change their own address here. It switches only once the new address is verified, so a typo can't lock
  them out. The console still doesn't let them change their own (ADR-0007).
- **Not through the admin API:** its action-email doesn't send `change_email` links. They need a pending address, and
  administrators change addresses directly (ADR-0007).

### Flood protection until step 5

- **One link per interval.** A link that users ask for themselves waits `LinkRequestInterval` (5 minutes by default) after the
  user's latest link of the same purpose, counted from that link's `created_at`. This covers forgot password, the sign-in page's
  new confirmation link and an email change.
- **Inside the interval** nothing is sent. Forgot password gives its usual answer, and the sign-in page says the earlier email
  holds the link.
- **What it limits:** anyone who knows an address can make it receive at most one email per purpose per interval. Limits per
  client address come with step 5's rate limiting.
- **Not for administrators:** links that administrators and the admin API send don't wait.
- **No migration:** `auth.action_tokens` already holds `created_at`.

### Failed emails (amends ADR-0013)

- **A failed link is deleted.** `ActionEmail.SendAsync` deletes the link it issued when its email fails, for every caller. Nobody
  holds its secret, and an unsent link mustn't hold back the next request through the interval. `user.link_issued` stays
  recorded. This replaces ADR-0013's "The link stays issued, unsent".
- **Registration** catches `EmailNotSentException` and answers: "Your account is created, but we couldn't send the confirmation
  email. Sign in to get a new link." The sign-in page now sends one. This replaces ADR-0013's decision that registration fails as
  before.
- **Tenant creation** keeps ADR-0013's 500 (follow-ups).

### Audit

New codes in ADR-0006's catalog:

| Code | Actor | Subject | When |
| --- | --- | --- | --- |
| `user.password_changed` | the user | the user | The user changes their password on the account page |
| `user.email_changed` | the user | the user | An `EmailChange` link changes the address. `data`: `notice` (`sent`, `failed`, `none`) |

Existing codes gain values, nothing else:

- `user.link_issued`: actor `anonymous` for forgot password. `purpose` gains `email_change`.
- `user.sessions_ended`: `cause` gains `password_changed`, for the sessions a password change ends.
- `user.reauthentication_failed` (ADR-0011): also when one's own password, asked again on the account pages, is refused. `action`
  gains `change_password` and `change_email`, with no `target`.

### Settings

| Setting | Default | Rule |
| --- | --- | --- |
| `EmailChangeLifetime` | 1 day | At most 30 days, ADR-0003's maximum |
| `LinkRequestInterval` | 5 minutes | From 0, which turns it off, to 1 day |

### Migration

One migration adds `new_email` (`text`, nullable) to `auth.action_tokens`. The table is already tenant-owned, with row-level
security. The purpose is stored as text, so `EmailChange` needs no change to the schema.

### Regression tests

Each security behavior gets an integration test:

- **Forgot password:**
  - the same page and no email for an unknown, erased or disabled user;
  - an unverified account gets the link that also verifies;
  - a failed email gives the same answer and logs no address;
  - the interval holds back a second request;
  - the link lasts the reset's lifetime.
- **The sign-in page:** an unconfirmed account's wrong passwords lock it, and the new link comes only after the right password.
- **Changing the password:**
  - a wrong current password is refused and counted;
  - the other sessions end and their refresh tokens are refused;
  - this browser stays signed in, with the same `sid`.
- **Changing the email address:**
  - the address doesn't change before the link is used;
  - the link is refused when the address is taken;
  - the old address is told and every session ends;
  - a password change voids the link.

## Consequences

### Positive

- **Users recover alone.** A forgotten password, a lost or expired confirmation or invitation, and a new address need no
  administrator. A tenant's first administrator whose invitation never arrived can use "Forgot your password?" on the tenant's
  sign-in page.
- **No enumeration through forgot password**, neither in its answer, nor through a mail outage, nor from the mail server's time.
- **A mistyped new address locks nobody out:** the old address works until the new one is proven, and an address someone doesn't
  hold can't be claimed.
- **The gap found while drafting is closed.** Unconfirmed accounts' passwords can no longer be guessed without limit.
- **Five follow-ups closed:** those of ADR-0002, ADR-0003, ADR-0004 and ADR-0011, and the registration half of ADR-0013's.

### Negative / costs

- **The in-memory queue can lose emails.** A forgot-password email is lost when the server restarts, or when the queue is full.
  The user asks again.
- **Some timing remains.** A known address still costs a few milliseconds of database writes in "forgot password" until step 5,
  as sign-in's password hash already does.
- **A mailbox can still be targeted.** Anyone who knows an address can make it receive one email per purpose per interval, until
  step 5's rate limits.
- **A second request within the interval sends nothing**, with the same answer. A user whose first email was slow waits up to
  five minutes.
- **An email change can reach someone else's account.** The link can go to an address that already has an account, whose owner
  gets an email they can ignore.
- **More moving parts:** a hosted service in an embedding app's process, an override of `RefreshSignInAsync` in the session
  code, a new purpose and a column.

### Follow-ups

- Count unconfirmed accounts' wrong passwords toward lockout, in its own change before this ADR's.
- Sign-in's time differs for unknown addresses (no password hash), and forgot password's by a few database writes. Decide with
  step 5's enumeration answers, for example by hashing for unknown addresses too.
- Tell the address when its password changes, with step 4's notification templates.
- Limits per client address on these pages (step 5).
- A durable outbox if step 4's notifications need emails that survive a restart.
- Tenant creation's answer when the first administrator's invitation can't be sent. Forgot password now gives that
  administrator a way in, but the admin API's 500 stays until its answer is decided, which changes the contract.
- The sweep of spent links (ADR-0003) also removes their pending addresses.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Send forgot-password emails during the request | The mail server's round trip, up to MailKit's two-minute timeouts, happens only for known addresses, and tells them apart. A slow mail server also holds anonymous requests. |
| A durable outbox: a tenant-owned table read by a worker | It survives restarts and retries, but needs a table, row-level security, a worker that goes through every tenant, retries and a sweep. A lost reset email costs the user one more request. Step 4's notifications are a better time to build it. |
| Everything in the background, the lookup and the issuing too | Every address would take the same time, but the worker would need an audit context that carries the request's client address and tenant. The gain is smaller than the time difference sign-in already shows. |
| Switch one's own address at once, unverified, like the administrators' path | A typo locks the user out: sign-in needs a confirmed address, and the reset goes to the typo. It also lets a user claim an address they don't hold, keeping its owner out of the tenant. |
| Say at once that the new address has an account | It tells any signed-in user which addresses have accounts in the tenant. |
| No flood protection until step 5 | Anyone could make the server email any user once per request, from an anonymous form. |
| A "send it again" button on the sign-in page | The button's request would need proof that the password was right: a protected, timed value in the form, or the password sent back. Sending once the password is right, as Keycloak does, needs neither. |
| End every session after a password change, this one included | Simpler, with no `RefreshSignInAsync` override. But the user who just proved their password signs in again, and apps signed in through this browser ask for it again. Keycloak and GitHub keep the current session. |
| Forgot-password invitations with the invitation's lifetime (7 days) | An anonymous request shouldn't make a link that works for a week. |
| Identity's token providers (`GeneratePasswordResetTokenAsync`, `GenerateChangeEmailTokenAsync`) | Excluded by ADR-0003: their tokens aren't stored, so they can't be single use, voided by purpose, or given our lifetimes. |
