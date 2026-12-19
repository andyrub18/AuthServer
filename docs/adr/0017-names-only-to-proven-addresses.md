# ADR-0017: Names only in emails to proven addresses

- **Status:** Accepted, amended by [ADR-0018](0018-names-only-in-administrators-password-links.md)
- **Date:** 2026-12-18
- **Deciders:** Project owner
- **Related:** amends [ADR-0016](0016-localization-branding-and-email-templates.md) (its placeholder table);
  [ADR-0003](0003-stored-action-tokens.md) (emailed links), [ADR-0004](0004-admin-api-and-service-clients.md) and
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (the admin API sets users' names),
  [ADR-0011](0011-administrator-takeover-safeguards.md) (the notice to an old address),
  [ADR-0014](0014-self-service-account-pages.md) (forgot password, the sign-in page's confirmation link, the email change)

## Context

ADR-0016 lets a tenant replace the text of any of its seven emails, and offers `{{first_name}}` and `{{last_name}}` in all of
them. ADR-0016's security review found that some of those emails go to an address that nobody has proven belongs to the user:

| Message | Sent to | Who chose the names |
| --- | --- | --- |
| `invitation` | An address an administrator or a product's back end typed | The same administrator or back end |
| `email_verification` | The address typed at registration, or one not yet confirmed | Whoever registered, where sign-up is open; else an administrator or back end |
| `account_setup_requested` | An unverified or invited account's address, after "forgot password" | As above |
| `email_change` | The new address a signed-in user typed | Whoever registered the account, or an administrator or back end |
| `password_reset` | The user's address, through the console or the admin API | An administrator or back end |
| `password_reset_requested` | A verified address, after "forgot password" | The account's owner, or an administrator or back end |
| `email_changed` | The old address, only if it was verified (ADR-0011) | As above |

Whoever chooses the names, and can make one of these emails go to an address they don't own, can put words of their choosing
into the tenant's email to any inbox, from the tenant's sender name and in its look:

- Where sign-up is open, anyone can register with someone else's address and a "first name" such as "Your account is locked,
  call +1 555 0100". The confirmation email then carries it.
- A product's back end often creates users from its own users' forms, as in an "invite a colleague" feature. AuthServer can't
  tell an administrator's typing from a product user's.
- A name holds up to 100 characters of free text.

ADR-0016's encoding keeps a name text, and the only link in the email is the real one. But many mail clients turn a URL or a
domain name written in plain text into a link, and the words read as the tenant's. Sign-up and invitations make AuthServer send
to unproven addresses anyway. It's the names that let someone else choose what such an email says.

AuthServer's own texts use no names, so today the risk exists only where a tenant's template uses them. ADR-0016 is accepted, and
only a new ADR changes its placeholder table. Nothing is released yet, so stored templates exist only in development databases.

## Decision

A user's names go only into an email to an address that has been proven to be theirs: the messages that always go to an
unproven address don't offer them, and the others leave them empty when the address isn't proven.

- **An address is proven** when the user confirmed it, by using a link sent there: Identity's `EmailConfirmed`, for the
  user's current address. The old address that `email_changed` goes to is proven, since the notice goes only to a verified one.
- **No names in** `invitation`, `email_verification`, `account_setup_requested` and `email_change`, which always go to an
  unproven address. ADR-0016's placeholder table becomes:

  | Placeholder | Messages |
  | --- | --- |
  | `{{tenant}}` | Every message |
  | `{{first_name}}`, `{{last_name}}` | `password_reset`, `password_reset_requested`, `email_changed` |
  | `{{link}}`, `{{expires}}` | Every message but `email_changed` |
  | `{{changed_at}}` | `email_changed` |

  The save rules refuse a name in the subject or the body of the other messages, as they refuse any placeholder a message
  doesn't have (`validation_failed` in the admin API, the error on the console's editor). The editor lists each message's
  placeholders, so it no longer shows names there.
- **Empty when unproven, in every message:** `EmailRecipient` says whether its address is proven. `EmailRecipient.For(user)`
  takes it from `user.EmailConfirmed`. A recipient at another address than the user's current one is unproven, unless its
  caller says otherwise. Only the notice to an old address does. `EmailComposer` gives `{{first_name}}` and `{{last_name}}`
  empty values when the address is unproven, whatever the message.
  - This covers what the per-message table doesn't: the admin API may send `password_reset` to an address not yet confirmed.
  - The names keep their keys, so a template written before this decision that uses them where they're no longer offered
    sends blanks, never the names and never the placeholder as written. The console's editor shows such a stored template's
    problems when it opens it. Saving it needs the names removed.
- **AuthServer's own texts** use no names, and don't change. No migration: no column or table changes.
- **Admin API:** no new endpoint, member or code. `PUT /tenant/email-templates/{message}/{language}` refuses names where the
  table above doesn't offer them. The contract suite checks it.
- **A new placeholder** says, in its row of the table, whether someone other than the address's owner can choose its value. If
  they can, it's offered only in messages to proven addresses, and empty otherwise.

### Regression tests

- **Rules:** names refused in the subject and in the body of each of the four messages; accepted in the other three.
- **Composer:** names empty for an unproven address, in every message, even when the template uses them; filled for a confirmed
  address, and in the notice to an old address.
- **Through real flows:**
  - Open sign-up with a chosen first name, and a stored template that uses names in `email_verification`, written to the
    database as one from before this decision would be: the email holds neither the name nor the placeholder.
  - The admin API's `password_reset` to an unconfirmed user, with a template that uses names: no names.
  - `password_reset_requested` to a verified user greets them by name.
- **Admin API:** `PUT` of `invitation` with `{{first_name}}` answers 400 `validation_failed`, in the integration tests and
  the contract suite.

## Consequences

### Positive

- Nobody can choose words in a tenant's email to an inbox that never proved it belongs to them: not someone registering with
  another's address, nor a product's user inviting a stranger.
- The rule is one sentence, enforced in one place (the composer), with the per-message table telling template authors what
  they can use.
- AuthServer's own texts, the database and the admin API's shape stay as they are.

### Negative / costs

- Invitations and confirmation emails can't greet the user by name, though they're the first email a user gets.
- A tenant's template that uses names in `password_reset` greets nobody when the admin API sends it to an unconfirmed address.
- A template stored before this decision, with names in one of the four messages, sends blanks until someone edits it.
  Development databases only.
- Every caller that writes to an address other than the user's current one must say whether it's proven. One that says so
  wrongly lets names through. Today only the notice to an old address does, and its test covers it.

### Follow-ups

- If consumers ask for personal invitations, a later ADR can offer a value the inviter can't choose, or names only from an
  administrator's console with that ADR's own safeguards.
- The vision's entry for this finding becomes this ADR's implementation.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Keep ADR-0016's table, and warn in the editor and the README | The people harmed aren't the tenant's administrators who read the warning, but strangers whose inboxes get the tenant's email. One template written for friendliness reopens it. |
| Names removed per message only, without the check on the address | `password_reset` keeps names, yet the admin API can send it to an unconfirmed address. The guarantee would rest on each message's usual case, which a new purpose or message can change. |
| The check on the address only, keeping names in every message's table | Template authors would see names offered in emails where they're always empty, and write "Hello {{first_name}}" for invitations that always come out "Hello ". |
| Keep names in invitations, trusting the inviter | A product's back end passes its own users' input; AuthServer can't tell an administrator from a product user who invites a stranger. |
| Restrict what a name may hold (no URLs, digits, dots or `@`) | Names are free text in every script. A rule strict enough to stop "Your account is locked, call us" refuses real names, and one loose enough for real names lets that through. |
| Truncate names in those emails | It shrinks the channel without closing it: a short domain or phone number fits. |
| Record who set each user's names, and use only trusted ones | A new column that every write path must set, and a back end's names often come from its own users' forms, so "set by a back end" doesn't mean trusted. |
