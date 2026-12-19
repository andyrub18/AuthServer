# ADR-0018: Names only in an administrator's password link

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Project owner
- **Related:** amends [ADR-0017](0017-names-only-to-proven-addresses.md) (its placeholder table), which amends
  [ADR-0016](0016-localization-branding-and-email-templates.md); [ADR-0004](0004-admin-api-and-service-clients.md) (accounts
  registered by someone else), [ADR-0011](0011-administrator-takeover-safeguards.md) (the notice to an old address),
  [ADR-0014](0014-self-service-account-pages.md) (forgot password, the email change)

## Context

ADR-0017 offers `{{first_name}}` and `{{last_name}}` in three emails, `password_reset`, `password_reset_requested` and
`email_changed`, and leaves them empty unless the user has confirmed the address. The security review of its implementation
(2026-12-19) found that a confirmed address doesn't mean its owner chose the names:

- **Sign-up, then the owner confirms.** Where sign-up is open, anyone can register another person's address, with a password
  and names of their own (ADR-0004). The confirmation email carries no names, nor does the page its link opens. Once the owner
  confirms, the address is proven. From then on "Forgot your password?" sends `password_reset_requested`, with the
  registrant's words, on anyone's request, once every `LinkRequestInterval` (5 minutes by default). The names also stay if
  the owner claims the account through `account_setup_requested`, whose link verifies the address and sets a password.
  Unless the owner claimed it that way, the registrant still knows the password. They can sign in and move the account to
  their own address, and `email_changed` then carries their words to the owner's verified address.
- **The notice to the old address.** `UserAdminService.UpdateAsync` applies a change's names before it composes the notice
  of the address change. ADR-0011 made that notice the warning of a takeover. So one admin API change, such as
  `{ "email": "...", "firstName": "Routine migration by IT, no action needed" }`, puts the words of the actor it warns
  against into the warning. That actor may be a back end with `admin.users.manage`, or a product user whose input it passes
  on. Composing the notice from the names before the change doesn't close this: an earlier change can set them.

`password_reset` differs from these two: only an administrator sends it.

- The console's user page offers it only for an active account with a confirmed address.
- The admin API sends it on `set_password`, and ADR-0017 leaves the names empty when the address isn't confirmed.
- Nobody can make AuthServer send it without an administrator's session or a back end's credentials.

Constraints:

- ADR-0017 is accepted, and only a new ADR changes its table.
- Nothing is released, so stored templates exist only in development databases.
- ADR-0017's mechanics apply as they are. The save rules refuse a placeholder a message doesn't offer. The composer leaves the
  names empty where they aren't offered. The console's editor lists a stored template's problems.

Out of scope: registration's link only verifies the address, so the registrant's password survives the owner's confirmation.
That is an account question larger than names, for its own ADR.

## Decision

Only `password_reset`, the link an administrator sends, offers a user's names. `password_reset_requested` and
`email_changed` don't: anyone can ask for the first, and the second warns against someone who may have chosen the names.

- **The placeholder table** (ADR-0017's, amended):

  | Placeholder | Messages |
  | --- | --- |
  | `{{tenant}}` | Every message |
  | `{{first_name}}`, `{{last_name}}` | `password_reset` |
  | `{{link}}`, `{{expires}}` | Every message but `email_changed` |
  | `{{changed_at}}` | `email_changed` |

- **ADR-0017's other rules stand:**
  - Names are filled only when the message offers them and the address is confirmed, so `password_reset` to an unconfirmed
    address still greets nobody.
  - The save rules refuse names in the other messages: `validation_failed` in the admin API, an error in the console's editor.
  - A template stored before this decision that uses names where they're no longer offered sends them empty. The editor lists
    its problems when it opens it.
- **Code:** `EmailMessages.OffersNames` is true for `password_reset` alone. Nothing else changes in the code: not
  `EmailRecipient`, not the composer, no migration, no admin API member or code. The notice's recipient still counts as
  proven, so a later placeholder that may go there needs no new decision about the address.
- **Docs:** the README's table and its note on names. Products are told to send their users to AuthServer's
  "Forgot your password?" page. A back end that sends `set_password` on a request it can't tie to the account's owner, such as
  its own "forgot password" form, makes `password_reset` a link anyone can ask for, names included.

### Regression tests

- **Rules:** names refused in the subject and the body of `password_reset_requested` and `email_changed`, as in the four
  messages ADR-0017 covers; accepted in `password_reset` only.
- **Composer:** names empty in every message but `password_reset`, even to a confirmed address and even when a stored template
  uses them; filled in `password_reset` to a confirmed address.
- **Through real flows:**
  - "Forgot your password?" for a verified user, with a template stored before this decision that uses names in
    `password_reset_requested`: no names, no placeholder.
  - An admin API change of address that also sets the names, with a stored `email_changed` template that uses them: the notice
    to the old address holds neither the old names nor the new ones.
  - The admin API's password link to a confirmed user greets them by name. This replaces ADR-0017's tests that greet by name
    in "forgot password" and in the notice.
- **Admin API:** `PUT` of `password_reset_requested` and of `email_changed` with names answers 400 `validation_failed`, in the
  integration tests and the contract suite.

## Consequences

### Positive

- No email that anyone can ask for, nor the warning of a takeover, carries words someone other than the address's owner chose.
- The sign-up case closes for every email AuthServer sends on its own, whether or not the owner confirmed the address.
- The change is one condition, carried by ADR-0017's mechanics, rules and tests.

### Negative / costs

- "Forgot your password?" and the notice can't greet the user by name. Only an administrator's password link can.
- Names still reach a confirmed address in `password_reset`, and they may not be the owner's: a registrant's, in the sign-up
  case, or a product user's, if a product lets one user set another's names. It takes an administrator or a back end to send it.
  A back end that sends it on anonymous requests reopens the forgot-password case. The README warns against both.
- A template stored before this decision with names in `password_reset_requested` or `email_changed` sends them empty until
  someone edits it. Development databases only.
- The placeholder table changes for the third time in two days (ADR-0016, ADR-0017, now this). Nothing is released, so no
  tenant's template is affected.

### Follow-ups

- The ADR for registration's link, whose registrant's password survives the owner's confirmation.
- If names in `password_reset` prove a problem too, a later ADR can take them out of every email: the first alternative below.

## Alternatives considered

| Option | Why not |
| --- | --- |
| No names in any email: take `{{first_name}}` and `{{last_name}}` out | It also closes the case left open here, where a registrant's names reach an administrator's link. But it takes the greeting from the one email someone chose to send, to an address its owner confirmed. That remaining case needs an administrator or a back end to act, which a stranger can't make AuthServer do. |
| Keep ADR-0017; compose the notice from the names before the change, and document the sign-up case | The notice's fix is partial: an earlier change can set the names. The sign-up case stays open to anyone, documented or not. |
| Names in `password_reset_requested` only when they were set after the address was confirmed | Every write path (registration, the admin API, the console, seeding) must record when the names changed. And names a back end sets after confirmation still aren't the owner's. It's ADR-0017's rejected "record who set each user's names" in another form. |
| Show the names on the page the confirmation link opens, so the owner can refuse | An owner who doesn't read them, or confirms anyway, gets them later. Users can't change their own names, so a wrong name stays. It does nothing for the notice. |
