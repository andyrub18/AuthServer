---
paths:
  - "src/**"
---

# Source conventions (.NET 10)

## Projects and what may depend on what

```text
AuthServer.Core                  users, sessions, action tokens, clients, API scopes, email. References Identity's stores and OpenIddict.Core, never ASP.NET Core
AuthServer.EntityFrameworkCore   AuthServerDbContext (schema `auth`), migrations, AddAuthServerEntityFrameworkCore(...)
AuthServer.AspNetCore            OpenIddict server, session cookie, endpoints, admin API, Razor pages (Area "Auth"), AddAuthServer(...) and MapAuthServer()
AuthServer.Host                  the standalone server: configuration and Program.cs only. No logic of its own
```

- Core never references `Microsoft.AspNetCore.*` (except Identity's stores) or EF Core. Persistence goes through Identity's `UserManager`
  and OpenIddict's managers, so the store can change without touching Core.
- Anything the Host does, an app embedding AuthServer must be able to do with the same public calls. If the Host needs something new, add
  it to the library and call it from the Host.
- Public surface: the `Add…`/`Map…` extension methods, the options, `AuthServerDefaults`, and the Core services an embedding app or the
  admin API calls. Everything else is `internal` (tests get `InternalsVisibleTo`). `sealed` by default.

## Embedding: never take over the host app

AuthServer can share a process, a DI container and a database with an app that has its own sign-in. So the library:

- registers **named** schemes (`AuthServerDefaults.AuthenticationScheme`) and policies (`SignedInPolicy`, `AdministratorPolicy`),
  each naming its scheme. Never `AddAuthentication("…")` with a default, never `AddIdentity` (it sets defaults), only `AddIdentityCore`.
- never adds middleware itself: the host calls `UseAuthServerTenancy()`, `UseAuthentication()` and `UseAuthorization()`. Never a global MVC filter or
  convention outside the Auth area. `UseAuthServerTenancy()` touches only `/t/…` and the server's own paths.
- keeps its URLs under `/t/{slug}` (pages under `/Auth`, endpoints under `/connect`), its static files under `/_content/AuthServer.AspNetCore/`, and its tables in the `auth` schema.
- registers replaceable services with `TryAdd…` (as `IEmailSender`), and reads its settings from the section given to `AddAuthServer`.
- never configures app-wide services: Data Protection, forwarded headers, CORS, cookie policy, `AllowedHosts`. The host does, and the README says so.

## C# style

- File-scoped namespaces, primary constructors where they read well, records for DTOs.
- Async all the way: `Async` suffix, `CancellationToken cancellationToken` last, passed down. Never `async void`, `.Result` or `.Wait()`.
- Ids are `Guid.CreateVersion7()`. Instants are `DateTimeOffset` from the injected `TimeProvider`, never `DateTime.Now`/`UtcNow`.
- Guards with the BCL's `ArgumentNullException.ThrowIfNull` and friends.
- Expected failures return `AdminResult`/`AdminResult<T>` (or `IdentityResult` from Identity). Exceptions are for bugs and infrastructure faults.
- Structured logging with message templates. **Never log** a password, token, code, client secret, cookie, security stamp or email address.
  Log ids (user id, client id). OpenIddict logs every request and response, and at Trace every token with its claims, through
  `RedactingLogger`, which `TenantServerFactory` gives each transaction. It keeps only the arguments and parameters on its lists.
  Never hand OpenIddict another logger, and never log an `OpenIddictRequest` or `OpenIddictResponse` yourself.

## Protocol: OpenIddict does it, we don't

- No hand-written protocol or crypto: no JWT built or parsed by hand, no own signing, hashing or token format. OpenIddict issues and validates
  every token; Identity hashes passwords; client secrets are hashed by OpenIddict and shown once. Random values come from `RandomNumberGenerator`.
  Two exceptions. `ActionTokenSecret` (ADR-0003): the BCL's SHA-256 of a 256-bit random secret, as a lookup key for emailed links.
  (`RequestLimits` hashes a typed email address too, only to give a counter's key a fixed size: it protects nothing.) And `LdapConnection`
  (ADR-0035): three LDAP operations on .NET's `SslStream` and `AsnReader`. It checks no password and no certificate itself.
- Never turn off an OpenIddict check (`EnableDegradedMode`, `DisableScopeValidation`, `DisableAudienceValidation`…) or PKCE.
  `DisableAccessTokenEncryption` is deliberate: access tokens are signed JWTs that any stack validates through JWKS.
- Every claim gets an explicit destination in `Protocol/ClaimDestinations.cs`. A claim with none stays out of every token.
  Profile and email claims go into tokens only when their scope was granted. A new claim is personal data until shown otherwise:
  give it the narrowest destination.
- `sub` is the user's id: stable, never reused, never the email.
- **Identity only.** No roles, permissions or groups in tokens for apps to authorize with. `User.IsAdministrator` (the session's
  `authserver_admin` claim) is AuthServer's own administrator flag, and `authserver_tenant` ties a session to its tenant: neither leaves the server.
- Redirects: clients' URIs match exactly (OpenIddict). Pages redirect only to local URLs (`LocalRedirect`, `Url.IsLocalUrl`).
  A client's redirect URIs use `https`, `http` or a private-use scheme with a dot (`ClientService.Validate`): OpenIddict's
  form_post page posts to them from AuthServer's origin, so a `javascript:` or `data:` URI would run there.
- **Revocation and introspection** ([ADR-0005](../../docs/adr/0005-token-revocation-and-introspection.md)) are OpenIddict's own endpoints.
  `AuthorizedParty` narrows OpenIddict's checks: a client revokes only tokens it's the presenter of, and an API client
  (`ClientType.Api`, whose id is an API scope's resource and which holds no other permission) introspects only access tokens it's
  an audience of. `RevokeRefreshTokenGrant` ends a refresh token's grant. Each sign-in is its own grant: never attach an
  authorization id at the authorization endpoint, so OpenIddict creates an ad-hoc one per code. A permanent authorization only
  records external consent: `ExternalConsent` checks it at the authorization and token endpoints, and `EndAllAsync` leaves it.

## Accounts and pages

- Razor Pages in `Areas/Auth/Pages`, with the shared layout and `wwwroot/css/authserver.css`. No JavaScript framework, no inline script.
  The one script is the static `wwwroot/js/passkeys.js` (ADR-0026), on the pages that ask for a passkey: it reads `data-` attributes, its
  texts included, makes no request of its own, and posts through a form with the antiforgery token. A page works without it. Nothing
  runs it in CI: check a change to it in a real browser, with a virtual authenticator.
- Every POST page keeps antiforgery (the Razor Pages default). Never `[IgnoreAntiforgeryToken]`.
- An antiforgery token names the user of the page that shows the form. A page under a policy sees the session's user, and so does an
  answer to the request that signed them in (new recovery codes). Any other page sees nobody, or the host app's user, even in a
  signed-in browser. So a form that posts to another page posts to one that sees the same user, or gets 400: the header's forms go to
  the account page's handlers where `ServerSessions.HasAuthenticated`, and the picker to `Account/Language` elsewhere. Never tell a
  session by `User.Identity.IsAuthenticated` or a claim on a page anyone may open. Test such a form with `TestBrowser.PressAsync`,
  which posts what the page shows to where the form says.
- No account enumeration: an unknown email, a wrong password, a locked or unconfirmed account get the same answer, and
  "forgot password" always answers as if the account exists. At sign-in the answer comes after one password hash, whatever the account
  (two for text that NFC changes, see "Passwords"): a path that refuses without checking the user's own calls `CheckDecoy` (ADR-0023). Only the right password on an unconfirmed account gets
  "confirm your email address" (and a new link, ADR-0014).
- **Registration** ([ADR-0019](../../docs/adr/0019-registration-sets-the-password-through-its-link.md)) asks for no password:
  `userManager.CreateAsync(user)` without one, so the account is `Invited`, then `ActionEmail.SendRegistrationAsync`, whose link
  (the `Invitation` purpose, for `EmailVerificationLifetime`, in the `registration` message) confirms the address and sets the
  password. Never let a password chosen before the address is proven survive its confirmation: a new way to create an
  account that a person other than the address's owner can start sets the password through the emailed link too.
- **Lockout** ([ADR-0022](../../docs/adr/0022-one-attempt-counted-at-a-time.md)): check a password only through
  `AuthServerSignInManager.CheckPasswordSignInAsync` or `PasswordSignInAsync`, which check the hash first, then decide the answer
  and count the failure in `IUserLockStore.RunLockedAsync`, on the user as read again. Never hash a password while holding the
  row (slow, open to anyone, and waiting keeps a database connection), never count outside it, and tell the attempt that locked
  the account with `LockedTheAccount(result)`, never by reading the lockout beforehand.
- **Passwords** ([ADR-0024](../../docs/adr/0024-password-policy.md), amended by
  [ADR-0025](../../docs/adr/0025-short-common-words-and-the-password-check.md)): `PasswordRules` is the one place with rules for a new password
  (the tenant's `PasswordMinLength`, the list in `CommonPasswords`, the user's and the tenant's own words). It is registered as an
  `IPasswordValidator<User>`, so every path that sets a password runs `UserManager.PasswordValidators`; one that hashes a password
  itself runs them first. Give it a `User` with their names and address, in a scope of their tenant, or it can't see their own words.
  Never set or read `IdentityOptions.Password`: it's a host app's. `UserPasswordHasher` is Identity's hasher after NFC: never compare,
  hash or normalize a password anywhere else, nor trim one. Normalize only through `PasswordText.Normalize`: the BCL's takes the square
  of the number of marks in a row, on text anyone can send. Text that NFC changes is checked as typed too, for passwords older than the
  ADR, and both checks always run: the number of hashes must never depend on the account or the answer. No character types, expiry
  or history: that needs an ADR. A page writes a refusal by its code (`Texts.Describe`), with a text in each language for each of the
  rules' codes a page can meet.
  `User.FailedPasswords` counts wrong passwords in a row, in the same save as the lockout's count, under the user's row; the right
  password and a link that sets a new one put it back to zero, and nothing else does. At `PasswordRules.MaxFailures` the password is
  blocked: `IsPasswordBlocked(result)`, checked before the lockout, and never told on the sign-in page.
- **Rate limits** ([ADR-0023](../../docs/adr/0023-rate-limits-and-one-answer-for-refused-sign-ins.md)): `RateLimits` holds the counters
  (one singleton, in memory), and `RequestLimits` applies them to a request: it sets 429 and `Retry-After`, and records `request.limited`
  once per limit, key, tenant and window. Never ASP.NET Core's rate limiting middleware or `RateLimiterOptions`, which are the host app's.
  A new way to sign in goes through `EnterSignInAsync` (an OpenID Connect provider's answer through `EnterProviderAnswerAsync`, which takes no
  place: nothing slow is computed here, and the provider may take its time; a SAML provider's takes one, and its form is read before; a
  directory's password through `AuthServerSignInManager.EnterDirectoryAsync`, which takes one of the places kept for directories, so that a slow one
  holds up no password checked here),
  counts its failures with `turn.CountFailure()` before the turn is disposed, and answers a refused turn without checking anything; a
  password asked again goes through `EnterCheckAsync`. A new anonymous form that
  can send an email asks `MayAskForEmailAsync` before it looks the address up. Wait for a turn before opening a transaction, never inside
  `RunLockedAsync`, and never twice in one request: with every place held, it waits on itself. (Identity's `PasswordSignInAsync` with an
  email calls the overridden one with a user: never call it.) A budget taken from only after the work gets an overdraft, as many as can
  run at once, or each refilled attempt lets them all through. Read a budget with `IsSpent`, never by asking the limiter for zero
  permits: that lets attempts through. A new limit gets its settings in `RateLimitOptions`, a reason in `AuditReasons` and a row in
  the README.
- **`RunLockedAsync` reads the user again**, so the user carries values the caller never checked, the new security stamp among
  them. Work that a cookie let in keeps the stamp from before the lock and compares it first inside it
  (`AuthenticatorService.IsStale`, `CurrentPassword.CheckAsync`): otherwise a request that waited while the password was reset,
  or the user disabled, opens a session or issues a link under the new stamp. With a changed stamp a code isn't looked at (a
  wrong password still counts), and an account page sends the browser to sign in (`Challenge`) instead of drawing itself with
  the user's new values. A change to the user not saved yet is lost: pass it to `EndAllAsync`'s internal overload, or save it first.
- **One save per change to a user.** Another request's wrong password can be counted between two saves, and the second then fails
  on the concurrency stamp with the change half done. `SessionService.EndAllAsync` is safe after a save: it rotates the stamp
  while holding the row.
- Sign-in goes through `AuthServerSignInManager`. A change of password or email updates the security stamp: the cookie's validation
  then ends the user's sessions, and the token endpoint refuses their refresh tokens. Keep both checks.
- **Sessions** ([ADR-0002](../../docs/adr/0002-server-side-sessions.md)): each sign-in opens a row in `auth.sessions`, named by the cookie's
  `sid`, and the cookie works only while the row lives. Ending all of a user's sessions goes through `SessionService.EndAllAsync`, which
  also rotates the stamp and revokes the user's grants and tokens. The stamp check is `SessionStampValidator`: never Identity's
  `SecurityStampValidator`, `ISecurityStampValidator` or `AddSignInManager`, which reach or replace the host app's own. Signing out
  deletes the server's cookie only. `AuthServerSignInManager.RefreshSignInAsync` keeps the browser in its current session (its
  `sid`, `auth_time` and `amr`), and only for the user the cookie names: call it after changing the signed-in user's own stamp.
  `SessionService.EndOthersAsync` ends every session but one, without rotating the stamp, for that case (ADR-0014). So every
  request also compares the cookie's stamp with the user's (`SessionService.ValidateAsync`, one read with the row): a copy of
  the kept session's cookie from before the change must not wait for the stamp check's interval. A mismatch ends the session.
- **Lifetimes** ([ADR-0029](../../docs/adr/0029-session-and-token-lifetimes-per-tenant.md)): how long a session, an access token or a
  refresh token lasts is `Lifetimes.InEffect(tenant, server)`'s to say, the tenant's own values and the server's (`LifetimeSettings`)
  together. Never read `CurrentTenant.Lifetimes`, `LifetimeSettings` or `AuthServerOptions` alone, but to show or check them. A session's
  end is computed, never stored: compare `last_seen_at` and `created_at` with `SessionService.CutoffsAt`, in queries too, so that a
  change counts at once. The cookie's own expiry only outlasts the row (30 days, not sliding): never make it decide. The token endpoint
  alone sets tokens' lifetimes, on the principal, through `TokenLifetimes.For`, which refuses a sign-in or a refresh token past the
  limits of now: a new grant type goes through it, or for tokens without a user sets `lifetimes.AccessToken`. Both maximums count from
  `auth_time`, so nothing but a sign-in may move it. A new lifetime needs bounds and a place in `Lifetimes.Validate`.
- **A tenant's settings** are saved through `ITenantStore.ChangeSettingsAsync` alone, which holds the tenant's row while
  `TenantSettingsService` checks the change against what is saved now. Read and saved apart, one of two changes at once would put back
  what the other just changed, a limit made shorter among them, with no event to show it.
- Emailed links work only while the user's security stamp is the one they were sent under, so a password or email change must go
  through a `UserManager` call that changes the stamp.
- **Emailed links** ([ADR-0003](../../docs/adr/0003-stored-action-tokens.md)) are stored action tokens, issued by `ActionTokenService` and
  used on the `Account/Action` page. Its GET only shows the link; the POST uses it. Never Identity's token providers.
  Send them through `ActionEmail.SendAsync`, which builds the link from `PublicOrigin` (required outside Development), never from a
  request's `Host` alone. A send that fails is logged by user id, purpose and exception type, its link is deleted, and it comes
  back as a failed `AdminResult` with `ActionEmail.NotSent` (`email.not_sent`); the sender's exception goes no further
  ([ADR-0013](../../docs/adr/0013-when-a-link-email-cannot-be-sent.md), amended by
  [ADR-0014](../../docs/adr/0014-self-service-account-pages.md) and
  [ADR-0015](../../docs/adr/0015-unsent-link-email-as-a-result.md)). A cancelled request still passes through as a
  cancellation. The compiler can't make a caller read the result, so every caller of `ActionEmail.SendAsync`,
  `SendRegistrationAsync` and `SendEmailChangeAsync` has an integration test that refuses the email (`factory.Emails.Refuse`)
  and checks its answer. The console's user and Invite pages say the email wasn't sent, the admin API's action-email answers
  503 `email.not_sent`, and registration says the account exists but the email wasn't sent, and points to "forgot password".
  Tenant creation has no answer yet: `TenantProvisioning` throws, naming the tenant's id and the code, so it reaches the error
  page (a 500) until its answer is decided.
- A page that answers an anonymous request about an address never waits on the mail server: forgot password issues the link
  in the request and hands the email to `LinkEmailQueue` (`ActionEmail.QueueRequestedAsync`). The hosted `LinkEmailSender`
  sends it in its own scope with the tenant set, and deletes the link if the send fails. The page's answer is one text for
  every address, sent or not, known or not.
- **Self-service** ([ADR-0014](../../docs/adr/0014-self-service-account-pages.md)): `Account/ChangePassword` and
  `Account/ChangeEmail` are under `SignedInPolicy` and ask for the current password through `CurrentPassword.CheckAsync`
  (lockout counted; a refusal records `user.reauthentication_failed` with the action). A password change ends the user's other
  sessions (`AccountService.ChangePasswordAsync`) and keeps this one. Once the user has an authenticator app,
  `CurrentPassword.CheckAsync` also takes a code from it or a recovery code: a missing one is refused before anything is
  checked, and a wrong password and a wrong code get one answer. Every page that asks the password again shows the code
  field when the user has `TwoFactorEnabled`, and passes it. An email change sends an `EmailChange` link to the new
  address with the address held in `action_tokens.new_email`; the address switches only when the link is used, and is refused
  then if another user took it. `PurposeFor` never returns `EmailChange`: administrators change addresses directly (ADR-0007).
  A link a user asks for (forgot password, a new confirmation link, an email change) waits `LinkRequestInterval` since the
  user's last link of that purpose (`ActionTokenService.MayRequestAsync`, which also refuses an unproven address that a directory gave,
  ADR-0033); links administrators send don't.
- **Two-step sign-in** ([ADR-0021](../../docs/adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md)):
  after the right password, a user with an authenticator app, or one who needs a second factor, gets no session.
  `AuthServerSignInManager.SignInOrTwoFactorAsync` signs in `AuthServerDefaults.TwoFactorScheme` instead (5 minutes, not
  sliding, never persistent, under the tenant's path), which only `Account/LoginCode` and `Account/LoginSetup` read, through
  `GetTwoFactorUserAsync` (tenant, stamp and `CanSignInAsync` checked). Never Identity's two-factor or remember-me schemes, and
  never a remembered browser: every Identity method that touches them is overridden, and Identity's passkey methods and
  `bypassTwoFactor` throw (see "Passkeys" below). A code is checked by
  `AuthenticatorService.CheckAsync`, with Identity's `AuthenticatorTokenProvider` registered as `AuthServer.Authenticator`
  (never Identity's default name): a code accepted once (5 minutes), wrong codes of both kinds counted toward lockout, 100
  wrong authenticator codes in a row blocking them until a recovery code is used. Every check and change of a user's second
  factor runs in `IUserLockStore.RunLockedAsync`, which holds the user's row and reads the user again: codes sent at once each
  count, and each sees the codes accepted before it (every one of the last 5 minutes, not only the last). A key that isn't
  stored yet is checked with `AuthenticatorService.IsRightForNewKeyAsync`, and travels between a setup page and its form in a hidden field protected by
  `AuthenticatorSetupKeys` (that user, 10 minutes). `AuthServerUserStore` keeps the key protected with Data Protection (purpose
  with the tenant's and the user's ids), recovery codes hashed with `IPasswordHasher<User>`, and AuthServer's own tokens
  (provider `[AuthServer]`) protected: never a key, code or recovery code in plain text, a log, an event or a URL. A page
  that shows a key or recovery codes is `no-store` on every answer (`[ResponseCache(NoStore = true)]`), whether it has a form or not.
  The session's methods go into `amr` (`AuthenticationMethods`: one claim per method in the cookie, one JSON-array claim in
  the ID token only). Whether a user needs a second factor is `MfaRequirement.AppliesTo`'s to say: the tenant's `mfa`, or the user's
  own `MfaRequired` ([ADR-0028](../../docs/adr/0028-requiring-a-second-factor-for-one-user.md)). Never read either alone, but to show
  it. It's enforced at sign-in and when setting up an app there, in the session cookie's validation (a session whose
  `amr` lacks `mfa` ends, cause `mfa_required`; the user's own comes with the session, `SessionWithUser`, without another query), at
  the token endpoint (`invalid_grant`), and when a user removes their app or a passkey, while holding their row: keep them all. A new
  way to open a session goes through `SignInOrTwoFactorAsync` too. Changing a user's own requirement leaves their stamp and their
  sessions alone, and a reset leaves the requirement. `UserAdminService.UpdateAsync` saves it, as the names, while holding the user's
  row: a wrong password counted meanwhile must not refuse it.
- **Passkeys** ([ADR-0026](../../docs/adr/0026-passkeys.md)): a passkey is a whole sign-in with two factors (`pop`, `mfa`), or the second
  step after a password. Both go through `AuthServerSignInManager`'s own passkey methods, never Identity's, which keep the challenge in
  a host app's cookie. `PasskeyCeremonies` makes the options and has Identity's `PasskeyHandler` check the answers, with options of
  its own (verification required, the domain from `PasskeyDomain`, never the request's `Host`). Never register `IPasskeyHandler<User>`
  or configure `IdentityPasskeyOptions`: they're the host app's. The handler's exception messages can quote what the browser sent:
  log the type only. The challenge travels in a protected hidden field whose purpose names the tenant and its use. When adding, it also
  holds the user's security stamp, inside and never in the purpose, which Data Protection logs at Trace: the password asked before
  is worth nothing once the stamp changed. An answer works once: `PasskeyService.UseAsync` decides that while holding the user's row. A refused passkey never counts toward lockout or the
  100 wrong passwords, only toward the IP address's limit, and every refusal gets one answer. A user with a passkey has a second
  factor: never offer them `LoginSetup` after a password, or a thief of the password sets up an authenticator of their own. For the
  same reason, where a second factor is required, nothing on the account pages removes a user's only one: the app never
  (ADR-0021), a last passkey without an app neither ([ADR-0027](../../docs/adr/0027-keeping-a-required-second-factor.md),
  `PasskeyService.IsOnlySecondFactorAsync`). Only an administrator's reset does.
  Passkeys live in `user_passkeys` through `IPasskeyStore`; events and URLs carry the row's id, never the credential id or the name.
- **Tenants' own providers** ([ADR-0030](../../docs/adr/0030-upstream-openid-connect-per-tenant.md)): `UpstreamProvider` alone speaks
  OpenID Connect with a provider, through ASP.NET Core's `OpenIdConnectHandler`, made for one request with that connection's options.
  Never `AddOpenIdConnect`, a scheme or registered `OpenIdConnectOptions`: they're the host app's. The handler gets no logger, since it
  writes the provider's own text: log the connection's id and an exception's type, and record a known OAuth error code only. Every call to a
  provider goes through `UpstreamBackchannel` (`https` only, no redirects, no proxy, no private address, checked as it connects): a
  tenant's administrator chooses those addresses. Never call one with another `HttpClient`.
  What a provider's claims are worth is `UpstreamClaims.Read`'s to say, and who they sign in `ExternalLoginService.ResolveAsync`'s: by the
  link, else by an address in the connection's domains that its kind vouches for. An administrator is never linked by address, only by
  themselves (`LinkOwnAsync`, in the session that the state names, where they typed their password, with that session's stamp). An address nobody
  had confirmed takes the account's password, passkeys, app, other links and sessions with it (ADR-0019). Every change of a link runs in
  `IUserLockStore.RunLockedAsync` and keeps `User.HasExternalLogin`, which `User.Status` reads: never set it elsewhere.
  Whether a provider is a user's only way in is `ConnectionService.IsOnlyWayInAsync`'s to say. A new way to sign in without the provider,
  or to get a password, asks it, and refuses with the answer it always gives. Another connection's provider is such a way too, whatever
  link the user has there (`FindOnlyWayInAsync` names the one that counts). Such a user can't change their own address
  ([ADR-0031](../../docs/adr/0031-an-address-whose-provider-is-required.md)): `ActionTokenService` refuses to issue the link (`EmailManaged`) and to use one
  sent before the rule. The sign-in page's first step depends on the typed
  address's domain alone, never on an account. Never put the address in a provider's URL (`login_hint`). A connection's secret goes in and
  never comes out: no page, answer, event, log or `ToString`.
- **SAML providers** ([ADR-0034](../../docs/adr/0034-sign-in-through-a-saml-identity-provider.md)) are connections of a fourth kind, and everything
  after a checked answer is ADR-0030's code. `SamlProtocol` is the only class that uses ITfoxtec.Identity.Saml2, never its MVC package: the
  library parses and verifies the signature, and `SamlProtocol` compares what it leaves to its caller (issuer, `bearer`, `Recipient`,
  `InResponseTo`, the confirmation's end, SHA-1 digests), on the assertion that was verified. Never read a value from the document around it,
  except that it reports a failure. Its exceptions can quote the provider's text: log a type or a fixed word. Never use another version
  without its hostile answers passing (`SamlProtocolTests`), nor a deprecated one.
  Before any XML is read: 256 KB for the whole body, one of the address's places, and the journey's cookie; then no DTD, 64 levels and 64
  attributes in scope (an element's and those of all around it, declared names included), scanned with a reader of our own, since the
  library's time grows with the square of both. That goes for a metadata document too. Every refused answer counts for its address, one that
  says the person gave up included: anyone can write it.
  The provider's post comes from another site, so the browser leaves the session's cookie out: `SamlProvider.Receive` signs no one in and
  touches no session. What the answer said waits in a protected `Lax` cookie for our own redirect to `/callback`, where
  `TakeAsync` takes it once (`answered_requests`). The journey's cookie alone is `SameSite=None`: never make another so.
  AuthServer never calls a SAML provider. SAML can't say that an address is verified, so the connection's domains are all that limits
  one: `SamlClaims.Read` says what an answer is worth, and a new attribute name goes there and into the README's table.
- **Directories, over LDAP** ([ADR-0035](../../docs/adr/0035-sign-in-with-a-directory-account.md)) are connections of a fifth kind, and
  everything after a right password is ADR-0030's code. `LdapProvider` is the only class that uses `LdapConnection`, and calls a server only
  after `LdapSettings.Allows` said so, each time: the list is the operator's, never a tenant's, and `AllowPrivateNetworks` has no say in it.
  - **`LdapConnection` stays small:** bind, search, unbind; TLS from the first byte, checked by .NET, with no download of certificates (they name
    addresses to fetch from); a bound on time, size, entries and messages. An answer it doesn't expect ends the connection. Every value goes
    into a request as bytes: never write a filter's text. Whatever it learns to read gets a hostile answer in `LdapConnectionTests`.
  - **An empty password or name is never sent:** directories answer "success".
  - **A password goes to one place only.** The directory's comes in `DirectoryPassword`, and never reaches Identity; no other form's password
    reaches a directory.
  - **Count before sending** (`IDirectoryAttemptStore.TakeAsync`, one statement), and don't tie the call to the browser's request: whoever hangs up
    would guess without end. The count is by the directory's id for the person. Give back only when the directory says that it didn't check the
    password, or that it was right: without an answer, it may have counted it
    ([ADR-0036](../../docs/adr/0036-what-a-directory-counts-and-the-service-accounts-password.md)).
  - **The service account counts too** (`DirectoryAttempt.ServiceAccount`), since anyone can start a sign-in. While all is well its refusals are counted
    after the answer, or right passwords at once would use the number up; a row means that its password is in doubt, and then it's counted before
    it's sent. Only an accepted bind, or another name or password (`IConnectionStore.ChangeAsync`), removes that row: never a sweep.
  - **Its password goes only where it was typed for:** another host, port or certificates need it in the same change
    (`ConnectionService.UpdateAsync`). A new setting that decides where it goes joins that rule.
  - **One answer for every refusal, after as many calls:** whoever isn't found, or may not be tried, gets a bind for nobody, with a random name
    and a random password as long as the typed one. What is refused without a call (a password or an address that is too long, another
    domain's address) is refused whoever it's for. The reason goes to the event, as one of `LdapProvider`'s words.
  - **A directory that can't be reached** takes nothing from a budget, so it leaves one event per connection, IP address and window
    (`RequestLimits.IsFirstUnreachable`): what no limit stops must not write a row each time.
  - **Read the connection again after the wait for a place,** with its secret, in one query (`IConnectionStore.FindWithSecretAsync`), and go on with
    what `AskAsync` returns: it may have been turned off, or have another server, which alone may get the password stored now.
  - Nothing the directory wrote reaches a log, an event, a page or an exception's text: a step, a result code, our own words.
  - A `userPrincipalName` finds someone and is never their address. The base and the directory's type never change, since the links hold its ids.
- **A lockout protects the password alone.** `IsAllowedAsync(user, signIn)`, at the authorization and token endpoints, looks at it only for
  a sign-in that a password opened (`AuthenticationMethods.IncludePassword`): a passkey's or a provider's goes on (ADR-0026, ADR-0030).
- A disabled user (`DisabledAt`) is refused in `AuthServerSignInManager.CanSignInAsync`, so every sign-in and refresh path refuses them.
  Disabling goes through `UserAdminService.DisableAsync`, or `DisableFromDirectoryAsync` for a directory (see "SCIM").
- **Console pages** (`Admin/`) call the same Core services as the admin API, without its limits on administrators and admin
  scopes (`forAdminApi: false`). They find records only through the current tenant's services and answer 404 otherwise. Search
  terms are posted, never put in a URL. After an action, a page redirects with a fixed `done` code that it maps to its own text.
  Erasing, deleting and replacing a secret go through a confirmation page. An administrator can't disable or erase themselves,
  or change their own email address: each would lock them out. Nor whether a second factor is required of them (ADR-0028).
- [ADR-0011](../../docs/adr/0011-administrator-takeover-safeguards.md): changing another administrator's address, sending them a
  link, disabling or erasing them, removing their authenticator app and passkeys (ADR-0021, ADR-0026), or changing whether a second
  factor is required of them (ADR-0028), asks for one's own password, each time, and a code when one has an authenticator, through `AdministratorPassword.RefusalAsync`
  (Identity's `CheckPasswordSignInAsync` with lockout counted; a refusal records `user.reauthentication_failed`). So does
  inviting an administrator ([ADR-0012](../../docs/adr/0012-password-to-invite-an-administrator.md)), and creating, changing or deleting a
  connection to a sign-in provider (ADR-0030, `ConnectionPageModel.PasswordRefusalAsync`). A new console action that
  can make an administrator, or take over or lock out another one, asks too. The password binds from the form only
  (`[BindProperty, FromForm]`), as every form's secrets do: never as a page handler's parameters, which Razor Pages logs at Trace
  (`TraceLoggingTests`). Never keep, log or send back the password.
- `UserAdminService.UpdateAsync` and an email change link (`ActionTokenService`) tell a verified old address when the address
  changes (`AccountNotice.SendAsync`: no new address, no link), and `PasskeyService` a confirmed address when a passkey is added,
  and `ExternalLoginService` when they're linked to a provider, best effort: a send failure is logged by user id and type only, since mail servers quote addresses in their errors. Once the
  change is saved, ending the sessions, the notice and the event take no cancellation token: a caller that hangs up must not skip them.

## Languages, texts and branding

- [ADR-0016](../../docs/adr/0016-localization-branding-and-email-templates.md): user pages and emails speak `en`, `fr` and `ht`
  (`Languages.Shipped`), in the languages each tenant enables. The console stays English.
- Texts live in `.resx` files: the pages' in `AspNetCore/Resources/PageTexts*.resx`, the emails' defaults and the durations in
  `Core/Resources/EmailTexts*.resx`, read through their generated classes' `ResourceManager`. A new text goes into all three
  languages; `LocalizationTests` checks every key and its placeholders in each. A `.ht.resx` item needs `Culture="ht"` and its
  `LogicalName` in the project file, and a `None` item copies the Creole satellite assembly to referencing projects: MSBuild
  knows no `ht` culture, and would silently fall back to English.
- In `.cs` files, name those classes through their namespace (`Resources.PageTexts`, `Resources.EmailTexts`), never with a
  `using`: `dotnet format`'s workspace doesn't generate them, and removes the `using` as unnecessary. Views get it from `_ViewImports`.
- Never ASP.NET Core's localization: no `UseRequestLocalization`, `IStringLocalizer`, `IStringLocalizerFactory`,
  `LocalizationOptions`, MVC's view or data annotations localization, and never a replaced `IdentityErrorDescriber`: each is
  app-wide. The Auth area's convention gives user pages `PageLanguage.Filter` (a resource filter, so before model binding) and
  the console `PageLanguage.EnglishFilter`; each sets the request's culture and puts the old one back. `Branding/` pages get
  neither. The error page reads nothing stored, since its error may be the database's: its filter skips the signed-in user's
  language (`fromRequestOnly`), and the layout its logo and the picker (`TenantLook.NothingStored`).
- Validation messages come from `ErrorMessageResourceType = typeof(Resources.PageTexts)`. `[Display]` needs a public resource
  type, so labels are written in the views. Core's messages stay English, for the admin API and the console: a user page maps a
  failure's code to its own text, and Identity's errors by `IdentityError.Code` (`Texts.Describe`).
- A page's language comes from `PageLanguage.ChooseAsync`, in ADR-0016's order, and only among the tenant's languages. The picker
  (`PageLanguage.PickAsync`) is a POST that keeps an enabled language's exact tag only, sets `AuthServer.Language` under the tenant's
  path, saves a signed-in user's language (`AccountService.SetLanguageAsync`, which records `user.updated`) and returns to a
  local URL only.
- Every email is one of `EmailMessages`' codes, composed by `EmailComposer.ComposeAsync`: in its recipient's language
  (`CurrentTenant.LanguageFor`), never the actor's or the page's, from the tenant's template or the default, in the tenant's look,
  from its sender name. Never write an email's text or HTML anywhere else. A link email is composed in the link's tenant:
  `ActionEmail`'s send methods take the `EmailComposer` from the same scope as their `ActionTokenService`, and refuse one of
  another tenant before issuing anything (`TenantProvisioning` invites a new tenant's administrator with that tenant's
  scope's token service, composer and sender, from the operators' request); `LinkEmailSender` composes and sends in its own
  scope, set to the email's tenant. A link whose email can't be composed is deleted. `EmailMessage.ToString()` and
  `RenderedEmail.ToString()` print none of the email: a subject may hold the recipient's name.
  A user's names go only into the password link an administrator sends, to an address proven to be theirs
  ([ADR-0017](../../docs/adr/0017-names-only-to-proven-addresses.md),
  [ADR-0018](../../docs/adr/0018-names-only-in-administrators-password-links.md)): only `password_reset` has them
  (`EmailMessages.OffersNames`), and `EmailComposer` leaves them empty unless the recipient's `AddressProven` is true too.
  `EmailRecipient.For(user)` takes it from `EmailConfirmed`; a caller that writes to another address says whether it's proven.
  A new placeholder whose value someone other than the address's owner can choose goes only into a message that nobody
  else can trigger and that warns against no one (today `password_reset` alone), and needs an ADR.
  A new email adds a code, its placeholders and its texts in the three languages. `EmailRenderer` substitutes values once
  and HTML-encodes everything a tenant wrote: no template engine, no markup, no link but the real one.
- **Themes** ([ADR-0037](../../docs/adr/0037-themes.md)): `ThemeCatalog.LookOf(tenant)` alone says what a tenant's pages and emails look
  like: its theme, else the one named `default`, else AuthServer's own, with its accent color over it. Never read `CurrentTenant.Theme` or
  `AccentColor` for a look. A `Look` holds only colors, quoted font names and numbers that were checked, so `LookStyle` writes it into the
  page's `<style>` without encoding, and `EmailRenderer` into style attributes: a new setting needs a check as strict in
  `ThemeCatalog.Problems`, and never free text. `authserver.css` names every color and corner through its variables (`LookStyleTests` compares
  them with `ThemeColors`): links and outlines are `--link`, the shade of the accent color that reads, and only filled buttons `--accent`.
  A new color for text goes into `Palette.TextPairs`. A theme that is gone never fails a request, nor another change to the tenant.
- The partial views `_AuthServerHead`, `_AuthServerBrand` and `_AuthServerNavigation` are public names (ADR-0037): an embedding app's own
  layout includes them. Keep each working alone, on the error page and outside a tenant too, and put nothing in `_Layout` that such an app
  would need.
- Branding: only a value `Branding.IsAccentColor` accepts is stored, and so reaches a page's `<style>`. A logo is PNG, JPEG
  or WebP by its first bytes (`Branding.LogoTypeOf`), never SVG, and `Branding/Logo` serves it with its stored type, `nosniff`
  and `default-src 'none'`. A sender name has no control or invisible formatting characters (`UnicodeCategory.Format`), and
  a template no NUL. Dates in emails are `yyyy-MM-dd HH:mm UTC` in every language; durations come from `Durations.Describe`.

## Admin API

- [ADR-0004](../../docs/adr/0004-admin-api-and-service-clients.md): `/t/{slug}/api/admin/v1`, in `AspNetCore/AdminApi`, for service clients'
  client-credentials tokens. Authentication is the `AuthServer.AdminApi` scheme: the bearer header only, validated by OpenIddict's
  `ValidateTokenContext` with the tenant's server options. Never OpenIddict's validation package: it holds one set of keys.
- Each endpoint requires the policy of its scope (`AdminUsersReadPolicy`, `AdminUsersManagePolicy`, `AdminAuditReadPolicy`,
  `AdminClientsManagePolicy`, `AdminTenantManagePolicy`, `AdminConnectionsManagePolicy`, `AdminTenantsManagePolicy`; SCIM's is `ScimManagePolicy`). A change needs manage. A new scope goes into `AdminScopes`, is registered
  with OpenIddict, and gets its policy. `admin.tenants.manage` lives in the operators' tenant only: `ClientService` grants it nowhere
  else, and its policy checks the tenant too ([ADR-0007](../../docs/adr/0007-admin-api-users-clients-scopes-tenants.md)).
  `admin.tenant.manage` (no "s") is any tenant's own languages, branding and email templates (ADR-0016), reserved like the others.
- JSON goes through `AdminApiResults`: its own serializer options, explicit body reading, RFC 9457 problems with a stable `code`.
  Never minimal APIs' body binding, `Results.Problem` or `Results.Created`: they use the host app's JSON options.
- Core services do the work and return `AdminResult` with an `AdminError` code. The console calls the same services.
- Log who did what by ids: the calling client (`sub`) and the user. Never an email address, nor one in a URL: lookups by email are POSTs.
- The API reads AuthServer's administrators but doesn't change or erase them (`UserAdminService.Protected`). It never grants an
  admin scope, and a client that holds one gets `ClientService.Protected` for every change: a leaked `admin.clients.manage` secret
  must not mint admin credentials. `ClientService` checks both (`forAdminApi`) on the client it changes, never the endpoint beforehand,
  and a client's first admin scope replaces its secret. Every answer is `Cache-Control: no-store`.
- `PATCH` bodies are JSON merge patches: a `MergePatch` class whose setters record the members present, so `null` (clear) and
  absent (leave) differ. Lists are replaced whole. Search terms travel in a POST body, never a query string.
- Paths use OpenIddict's ids for clients and scopes, `{id:guid}`: client ids and scope names may hold awkward characters.

## SCIM

- [ADR-0032](../../docs/adr/0032-provisioning-users-with-scim.md): `/t/{slug}/scim/v2`, in `AspNetCore/Scim`, for a tenant's directory. It signs
  in as the admin API's callers do, with `admin.scim.manage` (`ScimManagePolicy`), which opens nothing else, and shares the service client's
  budget. A token request without a scope gets that scope alone, when the client holds it: never another as a default.
- `DirectoryService` does the work, on top of `UserAdminService`: never change a user from an endpoint, nor around it. It checks the whole
  change before it saves any of it, and leaves administrators and another client's users alone (403). An answer never says more than
  `admin.users.read` would, and shows `externalId` only to the client that sent it.
- **Who disabled a user** is `DirectoryLink.DisabledByDirectory`: true only when the directory did. The directory enables only those
  (`EnableFromDirectoryAsync`), and an administrator's or a back end's `DisableAsync` takes the decision over. Each decides while holding the
  user's row. A new way to disable or enable a user goes through these methods.
- An address from a directory is never proven, and a directory never sets a password or causes an invitation. While nobody has proven it, a
  user with a `DirectoryLink` gets no link that they ask for themselves
  ([ADR-0033](../../docs/adr/0033-links-to-an-address-that-a-directory-set.md)): whoever holds the directory's secret could be reading that inbox.
  `ActionTokenService.WaitsForAdministratorAsync` says so, and `MayRequestAsync` refuses: a new link that a user can ask for goes through
  `MayRequestAsync`, and never sends one after it said no. Links that administrators and back ends send don't ask.
- What it reads is lenient where Entra or Okta need it (`ScimPath`, `ScimUserReader`): names in any case, `"False"`, unknown attributes ignored.
  A filter it can't apply is refused, never ignored: a directory would take the wrong user for a match. An error names the attribute,
  never the value. Its JSON and its errors are its own (`ScimJson`, `ScimResults`), the 401, 403, 404 and 429 included.
- Its URLs hold user names, as the standard has it: never log a SCIM request's query or path parameters but the user's id.

## Erased users

- [ADR-0007](../../docs/adr/0007-admin-api-users-clients-scopes-tenants.md): erasing a user (`UserAdminService.EraseAsync`) ends
  everything they hold, deletes their grants, tokens, links, claims and logins, and wipes their row through `IUserErasureStore`.
  The row stays, holding the id server-wide.
- The named query filter `AuthServerDbContext.ErasedUsersFilter` hides erased users from every query, Identity's included.
  A query that must see them ignores that filter by name, never `IgnoreQueryFilters()` whole (the tenant filter must stay).
- Both filters on users are named; a new filter on any tenant-owned entity is named too, as EF Core can't mix named and unnamed ones.

## Audit events

- [ADR-0006](../../docs/adr/0006-audit-events.md): `auth.audit_events`, append-only (triggers refuse `UPDATE`, `DELETE`, `TRUNCATE`).
  Never write code that changes or deletes an event. The one exception is the retention: `AuditSweeper` runs `AuditRetentionService`
  soon after the start and then each hour, in every tenant, and `AuditStore.DeleteBeforeAsync` names its cutoff to the trigger for its own transaction
  (`RowLevelSecurity.AuditSweepSetting`). Nothing else sets it.
- A security or administration action records its event through `AuditService.RecordAsync`, in the Core service that does it
  (so the console and the admin API record the same thing), after the change and before the answer that reports it. A new action
  gets a code in `AuditActions` (and `All`) and a row in the ADR's catalog. Codes never change meaning.
- An event holds ids and codes only: never an email address, a name, anything a person typed, a secret or a token. `data` is for
  non-personal values (scopes, a count, a cause).
- The actor comes from `IAuditContext` (`HttpAuditContext`): the admin API's client, or a session of the current tenant. When the
  action names someone the request didn't sign in (a password accepted, a link used, a registration), call `AuditService.Identify`.
  A refused sign-in passes `Actor: AuditActor.Anonymous` on its record. Work in another tenant's scope from the operators' console
  identifies the operator (`AuditActor.Operator`), whose events there carry no IP address.
- Never put AuthServer's administrator flag in an event: the admin API reads events, and never returns it (ADR-0004).
- If a failed write would leave a security action half done, finish the action first (a password set ends sessions, then records).
- `TenantService` changes tenants only with the operators' tenant current, where their events go.

## Persistence

- One `AuthServerDbContext`, schema `auth`, snake_case names, migrations history in `auth.__ef_migrations_history`.
- New migration: `dotnet ef migrations add <Name> --project src/AuthServer.EntityFrameworkCore --output-dir Migrations`.
  Read the SQL first (`dotnet ef migrations script --project src/AuthServer.EntityFrameworkCore`). Never edit a migration once it's committed.
- **Tenancy** ([ADR-0001](../../docs/adr/0001-tenancy-model.md)). A new table's entity implements `ITenantOwned`: `AuthServerDbContext` then adds the
  foreign key to `tenants`, the query filter on the current tenant, and stamps `TenantId` on save. Its migration ends with
  `migrationBuilder.EnableTenantRls("<table>")`, and `DatabaseIsolationTests` fails until it does. A unique index includes `tenant_id`.
  Only `tenants` and `data_protection_keys` belong to no tenant.
- The current tenant comes from `ITenantContext`, set by `UseAuthServerTenancy()` from the URL. Never take a tenant from a form, a query string,
  a claim or a client id. Never `IgnoreQueryFilters()` on a tenant-owned entity.
- Background work that touches tenant data sets the tenant on its own scope (`TenantContext.Use`) first; without one, queries return nothing.
- A new top-level path served inside tenants goes into `TenantResolutionMiddleware.ServerPaths`, and its endpoint group gets
  `TenantEndpointMetadata.Instance` and `TenantRequired.EndpointFilter`: outside a tenant the matcher policy drops them, so the host app's
  own routes on the same path keep working. Inside a tenant it drops every route without that metadata, except the library's static
  assets. The Auth area's pages get it through the convention in `AddAuthServer` (the error page gets `AlsoOutsideTenants`).
- Reads: `AsNoTracking()` and project to DTOs. No lazy loading.
- **Transactions** run inside `db.Database.CreateExecutionStrategy().ExecuteAsync(...)`: `ConflictRetryStrategy` tries an operation again
  on a serialization failure or a deadlock (ADR-0008), and EF Core refuses a transaction begun outside it. The whole lambda runs again
  on a retry: start it from a clean state (detach what an earlier attempt tracked), and do nothing in it outside the database.

## Seeding and the standalone server

- [ADR-0009](../../docs/adr/0009-container-image-and-seeding.md): `AuthServer.Core.Seeding`. `SeedFileReader` reads the file and checks
  every rule that needs no database (the admin API's JSON rules, references `${NAME}` filled from the environment, a value written in
  the file only in Development and Testing). `StartupSeeder` checks the rest against the database, then creates what's missing
  through the Core services, one DI scope per item. It never changes or deletes what exists, and never checks it again: an item
  that exists (a client by client id, a user by email, then by given id) is found before any check against the tenant's scopes
  or the password rules, so a change made in the console or the admin API never stops a start.
- [ADR-0010](../../docs/adr/0010-seeding-and-tenants-changes.md): a given id held by an erased user of the same tenant
  (`IUserErasureStore.IsErasedAsync`) leaves them erased, with a warning; only another tenant's user stops startup
  (`user.id_taken`). Never create an erased user again, nor reuse their id.
- `StartupSeeder.SeedAsync` takes the file's text, so every caller goes through the reader. The reader, the `Seed*` records and
  `ApplyAsync` are `internal`.
- [ADR-0020](../../docs/adr/0020-seeded-passwords-need-a-verified-address.md): `SeedFileReader` refuses a user with a
  `password` unless `emailVerified` is true, for every entry, existing users included. No account gets a password before the
  proof of its address: a new way to create one with a password requires a verified address too.
- A given client secret (`ClientService.CreateWithSecretAsync`) and a password given at creation
  (`UserAdminService.CreateWithPasswordAsync`) are `internal` to Core, for seeding alone. Never make them public or call them from
  the admin API or the console.
- Seeding's messages and logs name items by key (slug, scope name, client id) and users by position and id: never an email address,
  a secret or a password. A seed record that holds one overrides `ToString`.
- The standalone server's own hosting (forwarded headers from `ForwardedHeaders:KnownProxies` / `KnownNetworks`, the health
  endpoints) lives in `Program.cs`, since it's app-wide; what an embedding app could reuse (`AddAuthServerDatabase`) is in the
  library. `ForwardedHeaders:ForwardLimit` is how many proxies stand in a row: one by default, never unlimited. Never add the forwarded headers middleware with empty lists: ASP.NET Core then trusts every sender. For the same
  reason the server refuses `ASPNETCORE_FORWARDEDHEADERS_ENABLED` and a network with prefix length 0.

## Dependencies

- Versions live in `Directory.Packages.props` (central package management, transitive pinning). No `Version` on a `PackageReference`.
- A new package needs a reason: what it saves us that a short helper wouldn't. Check its license first. No Duende packages. One that ships
  gets a line in `THIRD-PARTY-NOTICES.txt`, with its license's text (`ThirdPartyNoticesTests`).
- CI refuses a package that NuGet marks as deprecated, transitive ones too: some fix a security flaw without an advisory (ADR-0034).
- The build treats warnings as errors. Vulnerability warnings (NU1901–NU1904) stay visible without failing the build: fix them by
  pinning a patched version, as `Microsoft.Bcl.Cryptography` is.
