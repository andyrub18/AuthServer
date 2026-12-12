---
name: add-feature
description: Implement one end-to-end slice of AuthServer — Core service, persistence and migration, endpoint or page or admin API, configuration, tests through real flows, README. Use when implementing a roadmap item from docs/vision.md that adds or changes behavior.
argument-hint: <roadmap item or short description>
---

# Implement: $ARGUMENTS

## 0. Frame it

- Find the item in `docs/vision.md` (roadmap and offering). Restate what it must do and which ADRs apply.
  If it isn't there, ask whether it belongs to the current step before writing code.
- Check it against `CLAUDE.md`'s principles: generic (not one consumer's), identity only, no hand-made protocol or crypto, embeddable.
  If it needs a decision no ADR covers (a new table's tenancy, a new endpoint family, a new package), run `/adr` first.

## 1. Plan (show it to the user first if more than a couple of files change)

The files to add or change, the migration, the settings, the tests, and the security behaviors that need a regression test.

## 2. Build it

1. **Core:** the service method, returning `AdminResult`/`AdminResult<T>` for expected failures. Unit tests for its rules.
2. **Persistence:** entity changes in `AuthServerDbContext`, then a migration
   (`dotnet ef migrations add <Name> --project src/AuthServer.EntityFrameworkCore --output-dir Migrations`). Read the generated SQL.
3. **Surface,** in `AuthServer.AspNetCore`:
   - a protocol endpoint: an OpenIddict passthrough in `Endpoints/`, mapped in `MapAuthServer()`;
   - a page: `Areas/Auth/Pages/…`, under the right policy in `AddAuthServer()`;
   - an admin API endpoint: under the admin API's group, with its scope check (once the admin API exists).
4. **Settings:** a property on `AuthServerOptions` with a safe default, validated at startup if it can be wrong. Never a secret in `appsettings.json`.

## 3. Tests

- Integration tests through real flows: `TestBrowser` for pages, `Oidc` for the protocol, tokens validated through JWKS.
- The happy path, each refusal, and a regression test for each security behavior (enumeration, redirects, lockout, revocation, authorization).
- Data from `TestData`, unique per test: tests run in parallel on one database.

## 4. Gates (all must pass; report the actual output)

```text
dotnet build
dotnet test
dotnet format --verify-no-changes
```

## 5. Close out

- README: the configuration table and any new step to run or connect.
- `docs/vision.md`: tick the roadmap item; add out-of-scope discoveries to its follow-ups.
- For changes to sign-in, tokens, accounts, the admin surface or persistence, run the `security-reviewer` subagent and fix its blockers.
- Report: what changed by project, the tests added, the gate results, open questions.
