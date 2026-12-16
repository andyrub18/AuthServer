# ADR-0012: Typing one's password to invite an administrator

- **Status:** Accepted
- **Date:** 2026-12-15
- **Deciders:** Project owner
- **Related:** amends [ADR-0011](0011-administrator-takeover-safeguards.md) (the console actions that ask for the password);
  [ADR-0004](0004-admin-api-and-service-clients.md) (invitations; the admin API never sets the administrator flag),
  [ADR-0006](0006-audit-events.md) (the catalog)

## Context

ADR-0011 makes an administrator type their own password again before four console actions on another administrator: changing
their address, sending them a link, disabling them, erasing them. It was chosen against a stolen administrator session. Its
consequences say: "A hijacked session can't take over the other administrators, nor disable or erase them, without the
administrator's password."

The security review of ADR-0011's implementation, on 2026-12-15, found that this doesn't hold. A stolen session can make an
administrator whose password the attacker knows:

1. On the console's Invite page, invite an address the attacker controls, with "Administrator of this tenant" ticked. Nothing asks
   for a password: inviting isn't one of ADR-0011's four actions.
2. Open the invitation and set a password.
3. Sign in as that new administrator. Their password passes every check ADR-0011 added, so they can change the other
   administrators' addresses, send them links, disable or erase them.

Disabling and erasing send no notice, so the other administrators may learn nothing until they're locked out. In the operators'
tenant, the same steps make a new operator.

The Invite page is the only way a session can make an administrator:

- The admin API never sets the administrator flag (ADR-0004).
- The console's user page shows the flag but can't change it.
- Seeding (ADR-0009) is the operators' configuration, not a session.
- Creating a tenant, from the operators' console or their admin API, makes that tenant's first administrator. It gives no power
  over another tenant's administrators: an operator acts in another tenant only when creating it.
- No page lets a user change their own address or password; the account pages sign in, register and use emailed links.

## Decision

In the console, inviting a user as an administrator asks for the acting administrator's own password, as ADR-0011's four actions
do. More broadly, a console action that gives someone an administrator's powers asks too.

- **When:** the Invite page's form is posted with "Administrator of this tenant" ticked (in the operators' tenant, that makes an
  operator).
  Inviting a user who isn't an administrator doesn't ask: they get no power over anyone.
- **How:** exactly ADR-0011's check, through the same helper:
  - `CheckPasswordSignInAsync(actingAdministrator, password, lockoutOnFailure: true)`, before the user is created;
  - the same refusal message, the same lockout counting;
  - the password is never stored, logged or sent back in the form, and is read from the posted form only.
- **The form:** the Invite page carries a "Your password" field, with a hint that it's needed only to invite an administrator.
- **Audit:** a refusal records `user.reauthentication_failed`, as in ADR-0011, with `data.action` = `invite_administrator`. It has
  no `target`, since nobody was created. When the password is accepted, the existing creation and link events follow.
- **The rule from now on:** a console action that can make an administrator, or take over or lock out another one, asks for the
  password. A future page that changes the administrator flag of an existing user asks the same way.

## Consequences

### Positive

- ADR-0011's promise holds: a stolen session can neither take over nor remove the other administrators, nor make an administrator
  who could.
- Nothing new to run: no migration, no new table, no new package. One more form uses the same helper.

### Negative / costs

- Inviting an administrator takes one more field.
- A rogue administrator who knows their own password can still invite one. Administrators are equals by design, as in ADR-0011.
- Like ADR-0011's other refusals, the event shows that its subject is an administrator. The console's own events already show it,
  since their actors are administrators.

### Follow-ups

- Telling the existing administrators when one is added waits for step 4's notification templates.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Leave invitations as they are, and record the gap | The stolen session is the threat ADR-0011 was chosen for. Through this gap, it can still disable or erase every other administrator, with no notice. |
| Tell the existing administrators when one is added, instead of asking | They'd learn after the fact. The new administrator can disable or erase them at once, and those actions send no notice. |
| Only the operators make administrators (no box on tenants' Invite pages) | Every new administrator would need the server's operators, who aren't the tenant's people. In the operators' tenant, the gap stays. |
| A new administrator can't act on other administrators for a while (24 hours, say) | It needs a column, a migration, and a time rule in every check. A legitimate new administrator is held back, and the attacker only waits. |
