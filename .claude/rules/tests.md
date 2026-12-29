---
paths:
  - "tests/**"
---

# Test conventions

xUnit v3 on Microsoft Testing Platform (`global.json`), with xUnit's own `Assert`. No assertion or mocking library: write a small fake.
`dotnet test` runs the three projects; the integration tests and the contract suite need Docker.

## Where a test goes

- `tests/AuthServer.Tests`: pure logic (claim destinations, validation, time rules). Internal types are visible to it.
- `tests/AuthServer.IntegrationTests`: anything that touches the database, the pipeline, a page or the protocol. It runs the real
  `AuthServer.Host` (`Program`) on a PostgreSQL container.
- `tests/AuthServer.ContractTests`: what a consumer relies on in the admin API and the protocol, checked over HTTP only (see below).

## Integration tests

- `AuthServerFactory` is an assembly fixture: one container and one host for the whole run, started in `InitializeAsync`.
  It uses `Ephemeral` credentials and a `CapturingEmailSender` (`factory.Emails`) instead of SMTP. `EncryptionCertificateTests` alone
  runs a production server's credentials, a certificate.
- The factory checks the security stamp on every request (`ValidationInterval` zero, on the options named `AuthServer.Session`), so every
  test goes through the refresh of the session cookie's claims.
- Tests run in parallel against the same database, those of one class too (`ParallelMode.All` in `AuthServerFactory.cs`). Each test
  creates its own data through `TestData` (`CreateUserAsync`, `CreateClientAsync`, `CreateApiScopeAsync`, `Unique(...)`) and never
  relies on rows another test made, nor on an order. A test that only holds with nothing else running, such as a burst that uses up
  the server's retries, says why and takes `[Fact(DisableParallelization = true)]`: rarely, since every other test waits for it.
  The unit tests and the contract suite run their classes in parallel, and the tests of a class one after another.
- A second server costs a start and a first request: share one (`factory.OneFailure`) when its settings allow. Make it with
  `factory.WithWebHostBuilder` or `WithLimits`, and its browsers with `AuthServerFactory.CreateBrowser`: both lock what
  `WebApplicationFactory` doesn't. Never call `CreateClient` or `CreateDefaultClient` on a server that tests share.
- Drive pages as a browser does with `TestBrowser`: it keeps cookies, doesn't follow redirects, and posts forms with their antiforgery token.
  `PressAsync` presses a button of a loaded page: use it for a form that posts to another page.
- Drive the admin API with `AdminApi` and a service client's token (`CreateServiceClientAsync`, then `Oidc.ClientCredentialsAsync`).
  Check a failure's status and its problem `code` (`AdminApi.ProblemCodeAsync`). Emailed links: `factory.LinkSentTo(email)` and `TestData.SecretOf`.
- Revocation and introspection: `Oidc.RevokeAsync`, and `Oidc.IntrospectAsync` with an API client (`CreateApiClientAsync` for an API scope's name).
  `Oidc.UserInfoStatusAsync` shows whether the server still accepts an access token that no API can introspect.
- Audit events: `factory.AuditEventsAboutAsync(tenant, AuditSubject.User(id))` or `factory.AuditEventsAsync(tenant, filter)` read
  them past the API; events of one request may share a millisecond, so compare sets, or order by `OccurredAt` across requests.
  Every test request comes from `AuthServerFactory.ClientAddress`, unless its browser was given another. Unit tests build services by hand with `FakeAudit`, which keeps
  events in memory.
- Audit retention: an old event is written through `IAuditStore` with an id as old as itself (`Guid.CreateVersion7(occurredAt)`), in a
  tenant of the test's own. What the server does each hour runs on a second server with a `HurriedClock`, whose long timers ring at
  once. The factory sets the longest retention, so no server deletes a test's old events; that second server sweeps every tenant, so
  give it 400 days or more, and other tests' events stay under 400 days old.
- Emails that fail: `factory.Emails.Refuse(address)` makes every send to that address throw, with the address in the message, as
  a mail server's answer would, or the exception given (a `TaskCanceledException` for a timeout); use an address no other test
  sends to. Every caller of `ActionEmail.SendAsync`, `SendRegistrationAsync` and `SendEmailChangeAsync` has such a test,
  checking its answer: the compiler can't make a caller read the result they return (ADR-0015). `factory.Emails.Accept(address)`
  lets that address's emails through again, for what a user does next. `factory.Emails.Hold(address)` keeps an email back
  until the test releases it. Console actions on another administrator, and inviting an administrator, post `YourPassword`
  (ADR-0011, ADR-0012; `AdministratorPasswordTests` covers the refusals), and `YourCode` when the acting administrator has an
  authenticator app (ADR-0021, `MfaAdministrationTests`).
- Emails sent in the background (forgot password, ADR-0014) arrive after the page answers: wait with
  `factory.Emails.WaitForAsync(address, count)`, read the link with `TestData.LinkIn(message)`, and check that something didn't
  happen only after something later did. A user's stored links, with their purpose and pending address, come from
  `factory.LinksOfAsync(tenant, userId)`; `TestData.EventuallyAsync(condition)` waits up to 10 seconds for a background effect,
  such as a link deleted after its email failed.
- Rate limits (ADR-0023) are off in the shared server, since every test comes from one address. A test about them starts its own with
  `factory.WithLimits([("SignInsPerEmail:Permits", "3")])`, or uses `factory.OneFailure`, a shared one where a single failed sign-in
  spends an address's budget, with addresses of its own (`AuthServerFactory.NewAddress()`). `AuthServerFactory.CreateBrowser(server, address)`
  sets where a browser's requests come from, or `NoAddress`. `Limits` has the sign-in page's two answers. The limiters run on the real
  clock, not `TimeProvider`: a test of the refill uses a window of a few seconds. The contract suite runs with the default limits.
- Languages and branding (ADR-0016): a test that changes a tenant's languages, look or templates makes a tenant of its own
  (`CreateTenantWithLanguagesAsync`, `ConfigureTenantAsync`, `SetLogoAsync` with `TestData.Png()`): other tests read
  `factory.Tenant`'s pages and emails. A page's language is its `<html lang>`. Razor encodes apostrophes (`&#x27;`) and
  non-ASCII characters, so assert on the encoded text. `TestData.LinkIn` and `UrlIn` find the one URL in an email's text,
  wherever its template puts it. Console uploads go through `TestBrowser.PostFileWithTokenFromAsync`.
- Themes (ADR-0037): `factory.Themed` is a shared second server with `TestThemes` (`harbor`, `forest` and `default`), and
  `factory.CreateThemedTenantAsync("harbor")` a tenant with one. The factory's own server has no themes, so such a tenant's is gone there.
  `EmbeddedLayoutTests` serves the pages in an embedding app's own layout, from `tests/AuthServer.EmbeddedLayout`, which is the README's.
  The rules, contrast included, are unit tests (`ThemeTests`, `LookStyleTests`). No test looks at a page: check a change to the style sheet
  in a browser, in light and dark.
- Erased users (ADR-0007): read the wiped row past the filter that hides it with
  `db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter])`, which keeps the tenant filter.
- Two-step sign-in (ADR-0021): `tests/Shared/Totp.cs` (namespace `AuthServer.Testing`, linked into both test projects) is what
  an authenticator app does: `Totp.Code(key, stepOffset)` and `Totp.WrongCode(key)`. The server never computes a code.
  `factory.SetUpAuthenticatorAsync(tenant, userId)` gives an `Authenticator` (key and recovery codes); it confirmed step 0's
  code (`SpentCode`; computed again, it may be the next step's), and a code works once, so a test types later steps, increasing (`Totp.Code(key, 1)`, then 2), which stay apart however
  the clock moves. `browser.TypePasswordAsync`, `TypeCodeAsync` and `SignInWithCodeAsync` drive the two steps;
  `CreateTenantRequiringMfaAsync` and `RequireMfaAsync` set a tenant's `mfa` (never on `factory.Tenant`: other tests sign in
  there); `RequireMfaOfAsync` sets one user's own requirement (ADR-0028), on any tenant. `TwoStep.KeyOn(page)` reads a setup page's key and its protected field, `RecoveryCodesOn(page)` the codes shown.
  The contract suite never switches its shared tenant to `required`. Codes sent at once: one browser per request, each past
  the password step, then `Task.WhenAll` (`Wrong_codes_sent_at_once_each_count_toward_the_lockout`).
  For a change that lands while an attempt waits, `factory.QueueOnUserAsync(userId, steps)` holds the user's row and queues each
  step behind the one before it (`ChangesMeetingAttemptsTests`): never a delay, nor `pg_stat_activity`, which PostgreSQL
  freezes for the length of a transaction.
- Passkeys (ADR-0026): `tests/Shared/SoftPasskey.cs` (linked as `Totp.cs` is) does what a browser and a phone do. A test spoils one
  member (`Origin`, `Flags`, `CrossOrigin`, `Count`, `UserId`) to check its refusal. `factory.AddPasskeyAsync(tenant, userId)` gives a
  user one, and sends its email: count a user's emails from there. `browser.UsePasskeyAsync` signs in with it alone,
  `UsePasskeyAfterPasswordAsync` as the second step; `AskedForPasskeyAsync(url)` and `PostPasskeyAsync` take the two halves apart. A
  challenge that expires needs a second server with a `MovedClock` as its `TimeProvider`, never the shared one. The test host serves
  no static file's content, so nothing here runs `js/passkeys.js`.
- Lifetimes (ADR-0029): `ConfigureTenantAsync(tenant, new TenantSettingsChange(Lifetimes: own => own with { … }))`, on a tenant of the
  test's own. A session is aged by moving its row's `created_at` and `last_seen_at` back (`TenantLifetimesTests.AgeAsync`). A token holds
  its own dates, and a cookie too: those need a second server with a `MovedClock`. OpenIddict rounds `expires_in` down, so check a range.
- Tenants' own providers (ADR-0030): `factory.ConnectAsync(tenant, kind, change)` makes a connection with a domain of its own to a
  `FakeProvider`, which signs what a test tells it to; the shared server reaches it without a network (`factory.Providers`), and any other
  issuer under the test host leads back to the server, so another tenant can be the provider. `connection.Person(email, subject)` is a good
  answer for its kind: spoil one member or claim (`with { Audience = … }`) to check its refusal, as with `SoftPasskey`.
  `browser.SignInWithProviderAsync` goes the whole way, `UseProviderAsync` gives the server's answer, and `GoToProviderAsync` stops at the
  provider. `AssertNotSignedInAsync(connection, response, problem)` checks a refusal: the page's fixed code, and no session. A change
  that lands while an answer waits: `ProviderAnswersMeetingChangesTests`. Make connections in a tenant of the test's own: in `factory.Tenant`, every other test's sign-in page would change. The contract suite makes them turned
  off, for the same reason.
- SAML providers (ADR-0034): `tests/Shared/FakeSamlProvider.cs` (linked as `Totp.cs` is) signs what a `SamlAnswer` says, right by default: spoil one
  member to check its refusal. The document's own checks are unit tests (`SamlProtocolTests`); the journey, its cookies and who gets
  in are integration tests. `factory.ConnectSamlAsync(tenant, change, provider)` makes a connection, `browser.GoToSamlAsync` gives what the
  provider reads, `AnswerAsync(server, …)` posts as a browser does from another site, with the `SameSite=None` cookies alone, and
  `FinishAsync` follows our own redirect. `UseSamlAsync` goes the whole way, and `SignInWithSamlAsync` expects a session. .NET's cookies don't know
  `SameSite`: post through `PostFromAnotherSiteAsync`, never with the browser's own client. An RSA key is slow to make: share one,
  unless the test is about keys.
- LDAP directories (ADR-0035): `tests/Shared/FakeDirectory.cs` (linked too) speaks LDAP over TLS on this machine, with an authority of its own, and
  keeps the `Binds` and `Searches` it was sent. `factory.ConnectDirectoryAsync(tenant, directory, change)` allows it, as the operator does, and
  makes the connection; `connection.NewPerson()` adds someone. `browser.TypeDirectoryPasswordAsync` gives the page's answer,
  `SignInWithDirectoryAsync` expects a session, and `AssertDirectoryRefusedAsync` the one refusal without one. `Spoil` changes an answer or hangs up,
  `OnBindAsync` makes it wait (`OnAccountBindAsync` for the service account), and `ExpectedAccountPassword` is what someone changed there. Assert what reached the directory, not only what the page says. The client's own checks are unit
  tests (`LdapConnectionTests`), each hostile answer with a time limit. `RealDirectoryTests` has a real OpenLDAP in a container, shared by its
  class: what the fake says is this project's own reading of LDAP.
- SCIM (ADR-0032): `factory.CreateDirectoryAsync(tenant)` gives a directory, a service client with its token, in a new tenant unless given
  one. `directory.CreateUserAsync`, `PatchAsync`, `SetActiveAsync` and `SendAsync` call as a directory does; `Scim.ReadAsync` and
  `Scim.RefusedAsync` check SCIM's content type and errors, and `factory.LinkOfAsync` reads the stored link. Entra's and Okta's requests are
  copied from their documentation: keep them as written. Links to an address that a directory set: `DirectoryAddressTests` (ADR-0033).
- Passwords (ADR-0024): `TestData.Password` meets the default rules; a password a test sets is a phrase of 15 characters or more, never
  one word with digits around it (ADR-0025), nor `Ada`, `Lovelace`, the address or the tenant's name alone. The rules themselves are
  unit tests (`PasswordRulesTests`). A test about the 100 wrong passwords in a row starts from a count near it, set in the database
  (`BlockedPasswordTests`): never 100 attempts.
- Personal data in logs: `factory.Logs` captures every log entry. Check that a test user's email address never appears in it.
  `factory.WithTraceLogging()` is a second server on the same database with OpenIddict at Trace, or another category such as
  `Microsoft.AspNetCore`, logging into the same `Logs`:
  drive a whole flow through it with `AuthServerFactory.CreateBrowser(traced)`, since its keys are its own.
- Drive the protocol with `Oidc`: authorize with PKCE, redeem the code, refresh. Validate tokens the way a real API does,
  from the discovery document and JWKS with `JsonWebTokenHandler` (`Oidc.ValidateAsync`). Never decode a token by hand to check it.
- Every security behavior has a test that would fail if it regressed: lockout, the same answer for unknown users,
  local redirects only, revocation on a security stamp change, admin pages refused to non-administrators, admin API calls refused
  without the right token, scope or tenant.

## Seeding, health and forwarded headers

- A test that needs other settings starts a second server on the shared database with `factory.WithWebHostBuilder(...)`, then
  checks the result through the shared server. Starting it (`_ = server.Services`) runs `Program` up to `Run()`, so a startup
  failure throws there.
- Seeding tests (`SeedingTests`) write their file to a temporary path and put secrets in environment variables with unique names
  (tests run in parallel, and the environment is the process's), removed when the test ends.
- Health and forwarded-header tests talk plain HTTP to `http://localhost`, as a TLS proxy or a probe would.

## Contract suite

`tests/AuthServer.ContractTests` (ADR-0008) checks what consumers rely on, as a consumer does: over HTTP only.

- Only `Hosting/` touches the server's code: it starts the Host in-process and creates the suite's tenant and service clients, as an
  operator would. Tests never reference a server type: they use `Consumer` and `ContractServer`, and write scope names, problem codes
  and members out as literals, since those are the contract.
- Read the members a test needs, with their types, and nothing else: never compare a whole body or the list of members, so a server
  that adds a member still passes.
- Each test makes its own data with unique names (`Consumer.Unique`, `Consumer.NewEmail`) and registers it with `Consumer.Cleanup()`,
  which erases users and deletes clients and scopes when the test ends. Never rely on another test's data or on a tenant being empty.
- A test must also pass against a remote server: no emails read, no logs, no database, no clock assumptions. Tenants tests need the
  operators' client and skip without it (`Assert.SkipUnless`).
- A behavior the suite checks also has an integration test, which can look past the API (events, rows, logs).
- The suite's tenant is shared, and its settings are the tenant's own: a test that changes them (`/tenant`, its logo, a
  template) puts back what was there, and those tests stay in one class (`TenantSettingsContractTests`), so they run one after
  another.

## Names

Test names read as sentences about behavior: `Unknown_emails_and_wrong_passwords_get_the_same_answer`,
`A_signed_in_user_gets_a_code_without_signing_in_again`. One behavior per test.
