# ADR-0013: When an emailed link can't be sent

- **Status:** Accepted, amended by ADR-0014 and ADR-0015
- **Date:** 2026-12-15
- **Deciders:** Project owner
- **Related:** [ADR-0003](0003-stored-action-tokens.md) (emailed links), [ADR-0004](0004-admin-api-and-service-clients.md) (the
  admin API's problem codes, which this extends), [ADR-0011](0011-administrator-takeover-safeguards.md) (its notice handles its own
  failures; its security review found this), [vision](../vision.md), "Follow-ups"

## Context

AuthServer emails a link (ADR-0003) from five places, all through `ActionEmail.SendAsync`:

- registration (a verification link);
- the console's user page (an invitation, a verification link or a new password);
- the console's Invite page;
- the admin API's `POST /users/{id}/action-email`;
- creating a tenant, from the operators' console or their admin API (the first administrator's invitation).

`ActionEmail.SendAsync` issues the link first. That makes the user's earlier unused link of the same purpose stop working and
records `user.link_issued`. Then it hands the email to `IEmailSender`.

When the sender failed, its exception left AuthServer unhandled:

- the console showed the error page, and the admin API answered 500 with no problem code (in the standalone server, the error
  page's HTML);
- the host's exception handler logged the exception with its message. A mail server refusing a recipient quotes the address
  there (for example `5.1.1 <…>: Recipient address rejected`), so the address reached the logs. CLAUDE.md's rule 7 forbids that.

ADR-0011's security review found this on 2026-12-15. No ADR said what a failed send should answer. ADR-0004 lists the admin API's
problem codes, and every code since has come with an ADR. On 2026-12-15, the owner chose clear answers over changing the logs
alone.

## Decision

A link email that can't be sent is logged by the user's id, the link's purpose and the exception's type. The console says the
email wasn't sent, and the admin API answers 503 with the problem code `email.not_sent`. Registration and tenant creation fail as
before for now: the error page, or a 500 with no problem code from the admin API's `POST /tenants`.

- **Where:** `ActionEmail.SendAsync` catches the sender's failure.
  - It logs a Warning: "The {Purpose} link for user {UserId} couldn't be sent ({Error})", with the exception's type as Error.
  - Then it throws `EmailNotSentException`, whose message carries the same ids. It holds no inner exception, since logs print
    those too.
  - A sender's own timeout counts as a failure. When the caller's request is cancelled, the cancellation passes through as is.
  - The type is logged by its full name: MailKit and the BCL each have an `AuthenticationException`.
- **No SMTP outside Development:** the sender that only logs emails in Development refuses elsewhere, and logs that at Error
  itself, in a fixed message. The caller logs the exception's type alone, and a wrong setting isn't an outage that passes.
- **`EmailMessage.ToString()`** prints the subject alone, so a sender of an embedding app that logs the message it's given logs
  neither the address nor a link's secret.
- **The link** stays issued, unsent. Nobody holds its secret. The user's earlier link of that purpose has already stopped working
  (ADR-0003), and `user.link_issued` stays recorded: it records issuing a link, not delivering it.
- **The console's user page:** sending a link answers "The email couldn't be sent: try again later. An earlier link of this kind
  no longer works."
- **The console's Invite page:** the user stays created. The page says the invitation couldn't be sent, and links to the user's
  page to send it again. Inviting again would find the address taken.
- **The admin API:** `POST /users/{id}/action-email` answers `503 Service Unavailable` with the problem code `email.not_sent`.
  - The code is added to ADR-0004's list. Within v1, changes only add.
  - Calling again issues a new link and tries again. There's no `Retry-After`, since AuthServer can't know when mail will work.
- **Registration and tenant creation** fail as before, with the logs fixed: the error page, and for the admin API's
  `POST /tenants` a 500 with no problem code, after the tenant and its administrator were created.
  - Nothing lets them send their link again yet: a user who registered can't ask for a new verification link, and a tenant's
    first administrator can be re-invited from the operators' tenant only once ADR-0007's follow-up is built.
  - "Check your email" or a success would mislead. A tenant's administrators can still send a verification link from the
    console to a user who registered.

## Consequences

### Positive

- No mail server's answer reaches a log or an exception through an emailed link, whatever the sender is: SMTP, or an embedding
  app's own `IEmailSender`.
- An administrator learns that the email didn't go, and how to send it again. A back end gets a stable code to retry on.

### Negative / costs

- **A failed attempt still ends the earlier link.** A user's working link of that purpose stops even when the new one never
  arrives.
- **`user.link_issued` can name a link that was never delivered.** The log has the failure; the event doesn't.
- **Registration and tenant creation** still fail without a clear answer when their link can't be sent.
- **The contract suite can't check `email.not_sent`:** it runs against servers whose mail it can't break. An integration test
  covers it.

### Follow-ups

- End the earlier links only once the new email has gone (ADR-0003's issuing order).
- A way to ask for a new verification link (the sign-in page, for an unconfirmed account), and re-inviting a tenant's first
  administrator from the operators' tenant (ADR-0007): then registration and tenant creation can answer clearly too.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Fix the logs alone, and keep the error page and the 500 | The owner chose clearer answers: after an error page, an administrator can't tell whether the link went, and a back end gets a 500 with no code to act on. |
| `502 Bad Gateway` | A mail server that's down never answered at all. Clients already treat 503 as "try again later". |
| An outbox: store the email, answer 204, and retry in the background | It needs a table, a worker and delivery statuses: infrastructure for a later step. Until then, the caller knows at once and retries itself. |
| Catch failures in a wrapper around `IEmailSender` | An embedding app replaces the sender (`TryAdd`), and the notice of ADR-0011 already handles its own failures. Every link goes through `ActionEmail`, so one place covers them all. |
| Revoke the unsent link when sending fails | Nobody holds its secret, so it can't be used; revoking it would add a write to a failure path for no gain. |
