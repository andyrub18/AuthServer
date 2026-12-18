# ADR-0015: A link email that can't be sent is a result, not an exception

- **Status:** Accepted
- **Date:** 2026-12-18
- **Deciders:** Project owner
- **Related:** [ADR-0013](0013-when-a-link-email-cannot-be-sent.md) (amended here: its `EmailNotSentException`),
  [ADR-0014](0014-self-service-account-pages.md) (the new callers, and the deletion of an unsent link),
  [ADR-0004](0004-admin-api-and-service-clients.md) (the admin API's problem codes, unchanged),
  `.claude/rules/src.md` ("Expected failures return `AdminResult`… Exceptions are for bugs and infrastructure faults")

## Context

ADR-0013 decided what AuthServer answers when an emailed link (ADR-0003) can't be sent, and how: `ActionEmail.SendAsync` logs
the failure by the user's id, the link's purpose and the exception's type, then throws `EmailNotSentException`. That exception
carries the same ids, and no inner exception, because a mail server's answer quotes the address (CLAUDE.md rule 7). ADR-0014 added
callers, and made a failed send delete its link.

Today seven places send a link through `ActionEmail`:

| Caller | What it does with a failed send |
| --- | --- |
| The console's user page | Catches the exception, says the email couldn't be sent and the earlier link no longer works |
| The console's Invite page | Catches it, keeps the user, links to their page |
| The admin API's `POST /users/{id}/action-email` | Catches it, answers 503 `email.not_sent` |
| Registration | Catches it, says the account exists but the email wasn't sent |
| The sign-in page (a new confirmation link) | Catches it, says it couldn't send a new link |
| The account page's email change (`SendEmailChangeAsync`) | Checks an `AdminResult` for a refused address, **and** catches the exception for a failed send |
| Tenant creation (`TenantProvisioning`) | Lets it through: the console's error page, or a 500 with no code from `POST /tenants` |

"Forgot password" (ADR-0014) sends through a background queue, and never throws for a mail failure.

So six of the seven callers catch the exception only to pick a message. A failed send is an expected outcome that every caller
handles, not a fault that nobody can handle, and the project's rule gives expected failures an `AdminResult`. The email change
mixes both styles for one call. On 2026-12-18 the owner asked whether exceptions were used for control flow here, and agreed to
replace this one.

What ADR-0013's exception gave, which a result loses: a caller that forgets to handle the failure fails loudly, with the error
page or a 500, instead of telling someone "check your email" when nothing went. C# can't force a caller to read a returned value:

- CA1806 ("Do not ignore method results") covers a fixed list of BCL methods, not ours.
- IDE0058 ("Expression value is never used") covers any call. In `src`, it flags 193 statements, mostly EF Core's fluent model
  building and DI registration (checked with `dotnet format style --diagnostics IDE0058` on .NET SDK 10, 2026-12-18). Limited
  to the Razor pages, it flags 4, but then it misses the admin API and tenant creation.

## Decision

`ActionEmail.SendAsync` and `ActionEmail.SendEmailChangeAsync` return an `AdminResult`. A send that fails comes back as a failure
with the code `email.not_sent`, and `EmailNotSentException` is deleted.

- **The result:** `ActionEmail.NotSent = new AdminError("email.not_sent", "The email couldn't be sent. Try again later.")`.
  - It's the code the admin API already answers with (ADR-0013), so the API's answer doesn't change: still 503 with that code.
  - `SendAsync` has no other failure. `SendEmailChangeAsync` also returns the refusals it has today (`email.invalid`,
    `email.same`), and its caller tells them apart by `Code`.
- **Unchanged from ADR-0013 and ADR-0014:**
  - The failure is logged at Warning by user id, purpose and the exception's full type name, never its message.
  - The sender's exception isn't kept, passed on or wrapped.
  - The link the failed email held is deleted.
  - A sender's own timeout counts as a failure.
- **Cancellation stays an exception.** When the caller's request is cancelled, `OperationCanceledException` passes through as
  today, and the link stays issued: the email may have gone. That's .NET's convention, and nobody is left to answer.
- **Each caller** reads the result and keeps its current answer. The pages and the admin API answer exactly as they do now.
- **Tenant creation keeps its 500** (ADR-0013, and ADR-0014's follow-up). `TenantProvisioning` turns the failed result into an
  `InvalidOperationException` naming the new tenant's id and the code, as it already does when the first administrator can't be
  created. Its answer changes the admin API's contract, so it's decided with that follow-up, not here.
- **`QueueRequestedAsync`** ("forgot password") keeps returning nothing: its page answers the same either way (ADR-0014).
- **Keeping the loud failure:**
  - Every caller of `ActionEmail`'s send methods has an integration test that makes the email fail (`factory.Emails.Refuse`)
    and checks its answer. All seven have one today.
  - `.claude/rules/src.md` and the security reviewer's checklist say so, for any new caller.
  - No analyzer is added: neither built-in rule fits (Context).

## Consequences

### Positive

- **One style for one outcome.** A failed send reads like the other expected failures in AuthServer: an `AdminResult` with a
  stable code, which the admin API, the console and the pages already handle. The email change no longer mixes a result and a
  catch.
- **Callers say what they do** on a failed send next to the call, without a `try` around it. The flow of each page reads top to
  bottom.
- **Nothing else changes:** no answer, log line, problem code, event or contract test.

### Negative / costs

- **A forgotten check fails silently.** A new caller that ignores the result tells the user the email went. The tests per caller
  and the review rule stand in for the compiler, which can't. No security check depends on it: the unsent link is deleted either
  way, and nothing about other accounts is revealed.
- **Tenant creation still throws** for a failed send, until its answer is decided. It's the one caller with no answer yet.
- **A small change across seven call sites**, in one pull request, with ADR-0013's rule in `.claude/rules/src.md` rewritten.

### Follow-ups

- Tenant creation's answer when the first administrator's invitation can't be sent (ADR-0013, ADR-0014). Then it reads the
  result like the others.
- If a check per caller proves too easy to miss, an analyzer that requires reading `ActionEmail`'s results, weighed against
  CLAUDE.md rule 8.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Keep `EmailNotSentException` (ADR-0013 as it is) | Six callers catch it only to choose a message, which is control flow; the email change keeps mixing a result and a catch. Its one gain, failing loudly when a caller forgets, is covered by the test each caller has. |
| A result for the email change only, the exception elsewhere | It removes the mixed call, but leaves one outcome with two styles, depending on which method sends the link. |
| A `bool`, or `TrySendAsync` returning one | An async method can't have an `out` value, and a `bool` can't carry the email change's refusals. `AdminResult` is already the type the admin API, the console and Core use for expected failures. |
| Enforce reading results with IDE0058 | Repository-wide it flags 193 statements, mostly fluent configuration that would need discards; limited to the pages, it misses the admin API and tenant creation. |
| A custom Roslyn analyzer | A new project to build and maintain for two methods. The tests per caller cover the same risk (CLAUDE.md rule 8). |
