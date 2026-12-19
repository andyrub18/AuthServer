# ADR-0019: Registration sets the password through its link

- **Status:** Accepted
- **Date:** 2026-12-19
- **Deciders:** Project owner
- **Related:** amends [ADR-0003](0003-stored-action-tokens.md) (registration's link) and
  [ADR-0014](0014-self-service-account-pages.md) (registration's answer when its email isn't sent);
  [ADR-0004](0004-admin-api-and-service-clients.md) (accounts registered by someone else),
  [ADR-0006](0006-audit-events.md) (events), [ADR-0016](0016-localization-branding-and-email-templates.md),
  [ADR-0017](0017-names-only-to-proven-addresses.md) and [ADR-0018](0018-names-only-in-administrators-password-links.md)
  (emails and their placeholders), [vision](../vision.md) ("Still open")

## Context

Where a tenant opens sign-up, anyone can register an account with an address, names and a password. Registration sends a link
that only confirms the address (`EmailVerification`, ADR-0003). Nothing ties the password to whoever holds the inbox:

- Someone registers another person's address, with a password of their own.
- They can't sign in yet: a user signs in only with a confirmed address.
- If the address's owner clicks the link, the account is confirmed, and the registrant's password signs in to it. The account
  looks the owner's: its address is confirmed, and its tokens say `email_verified: true`.
- A product that later grants access by address, such as an invitation into a workspace or linking accounts by verified address,
  hands that access to the registrant.

This is account pre-hijacking. ADR-0017's and ADR-0018's security reviews (2026-12-18 and 2026-12-19) found it, and the vision
records it under "Still open". AuthServer is an identity provider that several products trust, so its own sign-up must not
create the risk.

What protects the owner today:

- ADR-0004 asks a product that finds an unverified account to send both actions (verify and set a password), not
  `verify_email` alone, so the registrant's password is replaced. The console's user page follows it.
- "Forgot your password?" for an unverified account sends the same kind of link (`account_setup_requested`).

Neither helps once the owner has clicked the registration link: the account is then verified, and nothing replaces the password.

Other facts the decision relies on:

- A link with the `Invitation` purpose confirms the address and sets a password, in one use of the Action page. Invitations and
  "Forgot your password?" for an unverified account already send it.
- A user's status comes from their row: `Invited` when they have no password, `Active` when they have one, `Disabled` when
  disabled.
- The sign-in page sends a new confirmation link only after the right password (ADR-0014). It can't help a user who has none.
- Other accounts with an unconfirmed address and a password are those whose address an administrator changed. That user chose
  the password themselves.
- Nothing is released, so only development databases hold registered accounts.

## Decision

Registration asks for no password: the link it emails confirms the address and sets the password, so only whoever holds the
inbox ever sets one.

- **The Register page** asks for the first name, the last name and the email address. It creates the account without a
  password, so the account's status is `Invited`, and records `user.registered` as today.
- **Its link** has the `Invitation` purpose (confirm the address, set a password), and works for `EmailVerificationLifetime`
  (1 day by default), as registration's link does today. Using it records `user.email_verified` and `user.password_set`,
  as an invitation's does.
- **Its email** is a new message, `registration`, in the recipient's language and the tenant's look (ADR-0016). Its default
  text says that someone signed up at the tenant with this address, and that choosing a password through the link finishes
  it. It asks anyone who didn't sign up to ignore it.
  - Its placeholders are `{{tenant}}`, `{{link}}` and `{{expires}}`. It goes to an address nobody has proven yet, so it offers
    no names (ADR-0017, ADR-0018).
  - Tenants can replace its text, as for any other message: the admin API's templates and the console's editor take the new code.
- **When the email can't be sent,** the page says the account was created but the email wasn't sent, and points to "Forgot
  your password?", which sends a link that confirms the address and sets the password. The sign-in page can't send it: the
  account has no password yet. This replaces ADR-0014's "Sign in to get a new link".
- **A registrant who lost the email** uses "Forgot your password?" too, as an invited user does. Registering the address again
  answers that it's taken, as today, and the page offers "Forgot your password?" with that answer.
- **What stays:**
  - The sign-in page's new confirmation link, and the console's and the admin API's `verify_email` links, still only confirm the
    address. After this decision, the only accounts with an unconfirmed address and a password are those whose address an
    administrator changed. Those users chose their passwords.
  - Lockout, the same answer for every sign-in failure, and "Forgot your password?" don't change.
- **The status `Invited`** now means "has no password yet": an invited user, or one who registered and hasn't used the link. The
  admin API and the console show it as they do today. The audit tells the two apart: `user.registered` for a sign-up,
  `user.created` for an account an administrator made.
- **No migration:** no table or column changes. Accounts registered before this decision keep their passwords. Only
  development databases hold any.

### Regression tests

- **Registration:**
  - The account is created without a password, with an unconfirmed address and status `Invited`.
  - No password signs in to it before the link is used.
  - A `Password` field posted to the page anyway is ignored.
- **Someone else's registration:** someone registers an address. Its owner uses the link and chooses a password. The account
  then signs in with the owner's password only.
- **The link:** the `registration` email holds one link, in the recipient's language. Using it confirms the address, sets the
  password, records `user.email_verified` and `user.password_set`, and the user signs in.
- **When the email can't be sent:** the answer points to "Forgot your password?". That page then sends the
  `account_setup_requested` link at once: the link whose email failed was deleted, so it doesn't hold back the next (ADR-0014).
- **Templates:** `registration` is in the console's list and the admin API's. A `PUT` with `{{first_name}}` answers 400
  `validation_failed`, in the integration tests and the contract suite.
- **The sign-in page:** an account whose address an administrator changed still gets a new confirmation link after the right
  password.

## Consequences

### Positive

- A password set at sign-up can no longer outlive the owner's confirmation: no account registered through AuthServer has a
  password its inbox's owner didn't choose.
- ADR-0004's rule for accounts registered by someone else no longer depends on each product. Registration can't create the
  case it guards against.
- The pieces exist already: the `Invitation` purpose, the Action page that sets a password, and the forgot-password path for
  an account without one. The rest is one new message.
- The sign-up form is shorter.

### Negative / costs

- A new user chooses their password after opening the email, not on the sign-up form. Someone who signs up and never opens the
  email has an account they can't use until they do, as today.
- A new message to write in three languages, and one more template for tenants.
- `Invited` covers two cases. A product that reads a user's status can't tell an invitation from an unfinished registration
  without the audit events.
- Someone who registers another person's address still holds it until the owner claims it through "Forgot your password?".
  Their names stay on the account, which ADR-0018 keeps out of every email but an administrator's password link.
- The link sets the password of a new account for a day, longer than "Forgot your password?"'s hour. The account holds nothing
  until then.

### Follow-ups

- Registering an address that an unfinished registration holds could send it a new link and answer as a new registration. That
  would help the owner of an address someone else registered, and hide that an unfinished account exists.
- Unfinished registrations could expire, freeing their addresses.
- README: the Register page, the `registration` message, `EmailVerificationLifetime` (now also registration's link) and the
  status `Invited`.

## Alternatives considered

| Option | Why not |
| --- | --- |
| A link that only confirms asks for the account's password | Only someone with both the password and the inbox could confirm, which also closes the case. But users type their password again on the link's page, and that page gains a password check with lockout. The registrant's password still exists until the owner replaces it through "Forgot your password?". The owner chose the other option (2026-12-19). |
| A password at sign-up, and another on the link | Closes the case, but users choose a password twice, and the first is thrown away. |
| Keep registration as it is, and document ADR-0004's rule for products | The risk comes from AuthServer's own sign-up. Products can't see whether an account was registered by its owner, and the rule doesn't help once the address is confirmed. |
| Confirm before creating the account: registration keeps a pending sign-up, and the account exists only once its link is used | No unconfirmed accounts at all, and "taken" only for real accounts. But links belong to a user (ADR-0003), so a pending sign-up needs a table and rules of its own (tenancy, expiry, cleanup) for little more than this decision gives. |
| A new registration replaces an unconfirmed account, or unconfirmed accounts expire | Doesn't stop the owner from confirming an account someone else registered: it only shortens how long that account holds the address. Kept as follow-ups. |
