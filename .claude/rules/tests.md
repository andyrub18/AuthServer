---
paths:
  - "tests/**"
---

# Test conventions

xUnit v3 on Microsoft Testing Platform (`global.json`), with xUnit's own `Assert`. No assertion or mocking library: write a small fake.
`dotnet test` runs both projects; the integration tests need Docker.

## Where a test goes

- `tests/AuthServer.Tests`: pure logic (claim destinations, validation, time rules). Internal types are visible to it.
- `tests/AuthServer.IntegrationTests`: anything that touches the database, the pipeline, a page or the protocol. It runs the real
  `AuthServer.Host` (`Program`) on a PostgreSQL container.

## Integration tests

- `AuthServerFactory` is an assembly fixture: one container and one host for the whole run, started in `InitializeAsync`.
  It uses `Ephemeral` credentials and a `CapturingEmailSender` (`factory.Emails`) instead of SMTP.
- The factory checks the security stamp on every request (`ValidationInterval` zero, on the options named `AuthServer.Session`), so every
  test goes through the refresh of the session cookie's claims.
- Tests run in parallel against the same database. Each test creates its own data through `TestData`
  (`CreateUserAsync`, `CreateClientAsync`, `CreateApiScopeAsync`, `Unique(...)`) and never relies on rows another test made.
- Drive pages as a browser does with `TestBrowser`: it keeps cookies, doesn't follow redirects, and posts forms with their antiforgery token.
- Drive the admin API with `AdminApi` and a service client's token (`CreateServiceClientAsync`, then `Oidc.ClientCredentialsAsync`).
  Check a failure's status and its problem `code` (`AdminApi.ProblemCodeAsync`). Emailed links: `factory.LinkSentTo(email)` and `TestData.SecretOf`.
- Revocation and introspection: `Oidc.RevokeAsync`, and `Oidc.IntrospectAsync` with an API client (`CreateApiClientAsync` for an API scope's name).
  `Oidc.UserInfoStatusAsync` shows whether the server still accepts an access token that no API can introspect.
- Audit events: `factory.AuditEventsAboutAsync(tenant, AuditSubject.User(id))` or `factory.AuditEventsAsync(tenant, filter)` read
  them past the API; events of one request may share a millisecond, so compare sets, or order by `OccurredAt` across requests.
  Every test request comes from `AuthServerFactory.ClientAddress`. Unit tests build services by hand with `FakeAudit`, which keeps
  events in memory.
- Erased users (ADR-0007): read the wiped row past the filter that hides it with
  `db.Users.IgnoreQueryFilters([AuthServerDbContext.ErasedUsersFilter])`, which keeps the tenant filter.
- Personal data in logs: `factory.Logs` captures every log entry. Check that a test user's email address never appears in it.
  `factory.WithTraceLogging()` is a second server on the same database with OpenIddict at Trace, logging into the same `Logs`:
  drive a whole flow through it with `AuthServerFactory.CreateBrowser(traced)`, since its keys are its own.
- Drive the protocol with `Oidc`: authorize with PKCE, redeem the code, refresh. Validate tokens the way a real API does,
  from the discovery document and JWKS with `JsonWebTokenHandler` (`Oidc.ValidateAsync`). Never decode a token by hand to check it.
- Every security behavior has a test that would fail if it regressed: lockout, the same answer for unknown users,
  local redirects only, revocation on a security stamp change, admin pages refused to non-administrators, admin API calls refused
  without the right token, scope or tenant.

## Names

Test names read as sentences about behavior: `Unknown_emails_and_wrong_passwords_get_the_same_answer`,
`A_signed_in_user_gets_a_code_without_signing_in_again`. One behavior per test.
