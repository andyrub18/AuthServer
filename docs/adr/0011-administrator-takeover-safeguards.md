# ADR-0011: Safeguards against taking over another administrator's account

- **Status:** Accepted, amended by [ADR-0012](0012-password-to-invite-an-administrator.md)
- **Date:** 2026-12-15
- **Deciders:** Project owner
- **Related:** amends [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (it left telling the old address to step 4);
  [ADR-0004](0004-admin-api-and-service-clients.md) (the admin API never changes administrators),
  [ADR-0002](0002-server-side-sessions.md), [ADR-0003](0003-stored-action-tokens.md), [ADR-0006](0006-audit-events.md);
  [vision](../vision.md), "Follow-ups" (the item this answers) and section 8 (steps 4 to 6)

## Context

The console lets a tenant's administrators manage every user of their tenant, the other administrators included. The admin API
can't change an administrator (ADR-0004). An administrator can't change their own address, disable or erase themselves, since
each would lock them out.

One administrator can take over another's account in two steps, both from the console:

1. Change the other administrator's email address to one they control. The account becomes unverified, and its sessions end
   (ADR-0007).
2. Send that account an invitation link. It reaches the new address, sets a password, and signs in as the other administrator.

`user.updated` (with `email` in its `fields`) and `user.link_issued` record both steps, with the first administrator as actor.

This isn't a privilege escalation. A tenant's administrators are equals, and one can already disable or erase another. Keycloak,
Google Workspace and Microsoft Entra ID also let their top administrators reset each other's accounts. But as built, AuthServer
is weaker than they are in three ways, which the owner reviewed on 2026-12-15:

- **It's silent.** The victim's sessions end and they can't sign in, and nothing tells them why. ADR-0007 left telling the old
  address to step 4's email templates. The same is true whenever an administrator, or a back end with `admin.users.manage`,
  changes any user's address.
- **The attacker acts as the victim in the products.** The `sub` stays the same, so the products give the attacker the victim's
  permissions there, and record the victim as the one who acted.
- **A hijacked session is enough.** The realistic threat is a stolen administrator session (a copied cookie, a computer left
  unlocked), more than a rogue administrator. With one, an attacker can take over the other administrators, or disable or erase
  them, and keep the tenant. There's no way back short of the database: operators act in another tenant only when they create it,
  and re-inviting a tenant's administrator from the operators' tenant is still a follow-up of ADR-0007.

What constrains the answer:

- Emails are in English until step 4 brings languages and tenants' templates.
- MFA comes in step 5. Sign-in through an upstream identity provider, with no password of AuthServer's, comes in step 6.
- Identity keeps its default lockout: five wrong passwords lock an account for five minutes.
- ASP.NET Core Identity 10's `SignInManager.CheckPasswordSignInAsync(user, password, lockoutOnFailure)` checks a password without
  opening a session. Read in the `release/10.0` source, it first refuses an account that can't sign in (`CanSignInAsync`, which
  AuthServer extends to refuse disabled users) or is locked out. Then it checks the password; with `lockoutOnFailure`, a wrong one
  counts toward lockout.

## Decision

Whenever someone else changes a user's verified email address, the old address is told. And an administrator types their own
password again for each console action that can take over or lock out another administrator: changing their address, sending them
a link, disabling them, or erasing them.

### Telling the old address

- **When:** `UserAdminService.UpdateAsync` changes a user's address. That's the console and the admin API today, and an app that
  embeds AuthServer calling the same service.
- **Only a verified old address is told.** An unverified one may not be the user's (a mistyped invitation, say), and an email
  there would tell a stranger that the account exists.
- **Order:** after the change is saved and the sessions have ended, and before the audit event and the answer.
- **Best effort:** if sending fails, the change stands and the answer is unchanged. The failure is logged at Warning level, by user
  id, and the audit event records it.
- **What it says:** the email address of the account at the tenant (its display name) was changed on that date (UTC); this address
  no longer signs in to it; if that wasn't expected, contact whoever manages the account there.
- **What it leaves out:**
  - the new address, which may be someone else's data;
  - who made the change;
  - any link. There's nothing to act on in it.
- **Language:** English, like the other emails, until step 4 makes it a template (`email_changed`) in the user's language.
- **Where it's built:** in Core, through `IEmailSender`. It needs no link, so the console, the admin API and an embedding app all
  send it alike.
- **Audit:** `user.updated` gains a `data` member, `notice`, when the address changed. It's `sent`, `failed`, or `none` (the old
  address wasn't verified).

### Typing one's password again

- **The actions,** in the console, when the user acted on is another administrator of the tenant (in the operators' tenant, another
  operator):
  - changing their email address (a change to names or language alone doesn't ask);
  - sending them a link: an invitation, an email verification or a new password;
  - disabling them;
  - erasing them.
- **What doesn't ask:**
  - Ending their sessions, and enabling them: they can simply sign in again.
  - Actions on users who aren't administrators. The notice covers their address changes.
  - Actions on oneself. Changing one's own address, disabling or erasing oneself is already refused.
- **How:** each of those forms carries a "Your password" field. The page checks it for that action alone, with
  `CheckPasswordSignInAsync(actingAdministrator, password, lockoutOnFailure: true)`:
  - no session opens;
  - a wrong password counts toward the acting administrator's lockout;
  - a locked or disabled account is refused.
- **The password itself** is never stored, logged or sent back in the form.
- **Every time.** Each action asks again, with no window. These actions are rare, and nothing new is stored.
- **A refusal** gives one answer, whatever the cause: "That isn't your password, or your account is locked for now. Nothing was
  changed." The action doesn't happen.
- **Where it's checked:** in the console's page handlers, on the stored user each action changes. The admin API never changes
  administrators (ADR-0004), so the console is the only way. Core's services don't change: an app that embeds AuthServer and calls
  them directly is trusted code.
- **Audit events gain** (extending ADR-0006's catalog):

  | Action | Actor | Subject | Recorded when |
  | --- | --- | --- | --- |
  | `user.reauthentication_failed` | the administrator | the administrator | Their password, asked again for an action on another administrator, is refused. `data`: `action` (`email_change`, `link`, `disable`, `erase`), `target` (the other administrator's id) |

  `user.locked_out` is recorded when that refusal locks the account, with the administrator as actor. A password that's accepted
  records nothing more: the action's own event follows, with the administrator as actor.

### Later steps

- **Step 4:** the notice becomes a template, in the user's language, with the tenant's branding.
- **Step 5 (MFA):** typing the password again becomes "prove it's you" with the strongest factor the administrator has, such as a
  TOTP code or a passkey.
- **Step 6 (upstream sign-in):** an administrator without a password proves it through their identity provider (`prompt=login`,
  `max_age`) or with a second factor.

## Consequences

### Positive

- **A takeover is no longer silent.** The old address hears of it, and so does any user whose verified address someone else
  changes, through the console or the admin API.
- **A hijacked session can't take over the other administrators,** nor disable or erase them, without the administrator's password.
  Guessing it locks the account after five tries, and each try is recorded.
- **Nothing new to run:** no migration, no new table, no new package.

### Negative / costs

- **Administrators type their password** for each action on another administrator.
- **A rogue administrator** who knows their own password can still do all of it. Administrators are equals by design; what changes
  is that the victim is told.
- **The notice may reach a mailbox someone else now reads,** such as a former employee's forwarded address. It says only that the
  address changed, never the new one.
- **Best effort:** with the mail server down, the change happens without a notice. The event says `failed`, and the log names the
  user's id.
- **Products see a change:** a back end that changes users' addresses through the admin API now causes an email to each verified old
  address. The README says so.
- **Until step 4,** the notice is in English.
- **Wrong passwords can lock the acting administrator out** of signing in again for five minutes. Their current session goes on.

### Follow-ups

- The account page, when users can change their own address there (steps 3 to 5), tells the old address too.
- Re-inviting a tenant's administrator from the operators' tenant (ADR-0007's follow-up) stays the way back for a tenant whose
  administrators are all lost.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Only the operators change an administrator's address or send them links | Every routine change in a tenant would need the server's operators, who aren't the tenant's people. It also wouldn't stop a hijacked session from disabling or erasing the other administrators. |
| A window after typing the password (15 minutes, like GitHub's sudo mode) | It needs a column on sessions and a migration, and a stolen session inside the window acts freely. These actions are rare, so asking each time costs little. |
| Tell the old address, without asking for the password | A hijacked session could still take over or remove every other administrator. The victims would only learn after the fact, with no way back. |
| Ask for the password, without telling the old address | It stops a stolen session, but not a rogue administrator, and every other address change (back ends, users who aren't administrators) stays silent. |
| Two-person approval: a second administrator confirms | A tenant may have one administrator. It needs pending changes, notifications and expiry: far more than the risk calls for now. |
| Put a link in the notice to undo the change | The old mailbox would become a key to the account, and taking that key away may be why the address changed (a former employee's address). Undoing goes through an administrator. |
| Wait for step 4, as ADR-0007 planned | Takeovers stay silent until then. A plain English notice now costs little, and step 4 turns it into a template. |
