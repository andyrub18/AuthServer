# AuthServer

An OpenID Connect server for .NET 10, built on [OpenIddict](https://documentation.openiddict.com/) for the protocol and
ASP.NET Core Identity for accounts. It is meant to be reused across products: apps talk to it only through standard
OpenID Connect, and it ships as a library that runs either as its own service or inside another app.

**Status:** early. Users sign in with the authorization code flow (PKCE required) and get refresh tokens. There are
self-registration with email confirmation by single-use links, invitations, lockout, userinfo and logout, plus admin pages
for clients, API scopes and users. Sessions live on the server: users see theirs and can sign out everywhere, and
administrators can end a user's sessions. Products' back ends manage their users, clients and API scopes through an admin API,
as service clients, and the operators' service clients manage tenants.
Each tenant keeps an append-only record of sign-ins, failures and changes, which its administrators read.
One server hosts many tenants, each a separate identity provider with its own issuer, users, clients and signing key.
"Forgot password", the tenant's own settings, MFA and external identity providers are next.

## Layout

| Project | What it holds |
| --- | --- |
| `src/AuthServer.Core` | Users, sessions, emailed links, client and scope administration, email sending. No ASP.NET dependency. |
| `src/AuthServer.EntityFrameworkCore` | The database (PostgreSQL), in its own `auth` schema, and its migrations. |
| `src/AuthServer.AspNetCore` | The OpenID Connect endpoints, sign-in and admin pages, `AddAuthServer()` / `MapAuthServer()`. |
| `src/AuthServer.Host` | The standalone server: configuration and startup only. |
| `tests/AuthServer.Tests` | Unit tests. |
| `tests/AuthServer.IntegrationTests` | End-to-end tests against the real host and a PostgreSQL container. |
| `tests/AuthServer.ContractTests` | The contract suite: what products rely on, over HTTP only. Runs against the real host, or against your server. |

## Run it locally

You need the .NET 10 SDK and Docker.

```bash
docker compose up -d                       # PostgreSQL on localhost:5432, with the authserver role and database
dotnet user-secrets set "AuthServer:Bootstrap:Password" "<a password>" --project src/AuthServer.Host
dotnet run --project src/AuthServer.Host   # https://localhost:7028
```

The database is migrated at startup in Development. The first start creates the `system` tenant, for the server's
operators, and its administrator, `admin@localhost`, with the password you set. Sign in at
`https://localhost:7028/t/system/Auth` and open **Administration**: **Tenants** creates the tenants your products'
users sign in to, and **Clients** and **API scopes** set up apps.

Creating a tenant names its first administrator, who gets an email to set up their account. A tenant's administrator
manages its clients, API scopes and users, and invites users from **Users**. **Audit** lists the tenant's events.

- **Users** searches by email address or name (the terms are posted, never put in the URL) and by status. A user's page
  changes their names, language and email address, sends them an invitation, a password link or a verification link,
  signs them out everywhere, disables or enables them, and erases them. A new email address is unverified until the user
  verifies it. For an unverified account, send the link that verifies the address and sets a new password: someone else
  may have registered the address. Administrators manage the other administrators of their tenant, but can't disable or
  erase themselves, or change their own email address.
- A client's page replaces its secret (the old one stops at once, with the tokens the client got for itself) and
  deletes it (with its grants and tokens). An API scope's page deletes it once no client is allowed it. The console
  manages clients that hold admin API scopes; the admin API doesn't.

The compose file creates PostgreSQL's `authserver` role on a new volume only. If you have a volume from an earlier
version, remove it once: `docker compose down -v`.

Without an SMTP server, emails (such as confirmation links) are written to the console in Development.

## Connect an app

Each tenant is its own issuer. An app signs its users in through one tenant:

- Authority (issuer): `https://localhost:7028/t/<tenant>`.
- Discovery document: `https://localhost:7028/t/<tenant>/.well-known/openid-configuration`.

Tokens from one tenant don't validate at an app configured for another, and a client id means nothing outside its tenant.

- Use the authorization code flow with PKCE. Public clients (SPA, mobile) have no secret. Confidential clients
  (server-side apps) get one when they are created.
- Redirect URIs use `https`, `http`, or the app's own scheme with a dot in it, such as `com.example.app:/callback`
  (RFC 8252). Other schemes are refused.
- Scopes: `openid`, `profile`, `email` and `offline_access` (refresh tokens), plus your API scopes.
- Access tokens are signed JWTs (not encrypted). APIs validate them against the published keys, with the API scope's
  resource as the audience. Any standard JWT library works; no shared secret is needed.
- ID tokens carry `sid`, the id of the user's session on the server, and `auth_time`, when they signed in.
- Signing out (`/connect/logout` or the account page) ends that session. Refresh tokens are offline access: they keep
  working until they expire, the client revokes them, the user signs out everywhere, their password changes, or an
  administrator ends their sessions or disables them. Each of the last four also revokes the user's tokens.
- **Revocation** (`/t/<tenant>/connect/revoke`, RFC 7009): a client revokes only tokens issued to it. Revoking a refresh token,
  as when its user signs out, ends that sign-in's grant: its access tokens too. The user's other sign-ins, on other devices,
  keep working. Service clients revoke their own access tokens.
  An access token that an API validates on its own keeps working until it expires (1 hour by default).
- **Introspection** (`/t/<tenant>/connect/introspect`, RFC 7662), for an API that must see revocation at once:
  1. Create the API scope.
  2. Create an **API** client whose client id is that scope's API (its resource, or its name when it has none). It gets a secret.
  3. The API posts the tokens it receives with that client id and secret.

  It gets `active: true` and the token's claims for access tokens whose audiences include it. For anything else, a token that
  names no API among them, it gets `active: false` and nothing more.
- A client's **home URL** (optional) is where emailed links offer to send people back to, after they set their password.

## Manage users, clients and tenants from your back end (admin API)

A product's back end manages the tenant's users, clients and API scopes through the tenant's admin API, at
`https://localhost:7028/t/<tenant>/api/admin/v1` ([ADR-0004](docs/adr/0004-admin-api-and-service-clients.md),
[ADR-0007](docs/adr/0007-admin-api-users-clients-scopes-tenants.md)).

1. In the tenant's **Clients**, create a client of type **Service** with the admin scopes it needs. Copy its secret: it's shown once.

   | Scope | Allows |
   | --- | --- |
   | `admin.users.read` | Reading and searching users and their sessions |
   | `admin.users.manage` | Everything on users, reading included |
   | `admin.audit.read` | Reading the audit events |
   | `admin.clients.manage` | The tenant's clients and API scopes, except clients that hold an admin scope |
   | `admin.tenants.manage` | Tenants. Only in the `system` tenant, for the operators' automation |

2. Get a token with the client credentials grant:

   ```bash
   curl -s https://localhost:7028/t/<tenant>/connect/token \
     -d grant_type=client_credentials -d client_id=<id> -d client_secret=<secret> -d scope=admin.users.manage
   ```

3. Call the API with `Authorization: Bearer <access_token>`:

| Method and path | Does | Scope |
| --- | --- | --- |
| `POST /users` | Creates a user without a password: `email`, `firstName`, `lastName`, `language` (`fr`, `en-US`…), optional `id`. Answers 201 | manage |
| `GET /users/{id}` | Reads a user | read |
| `POST /users/lookup` | Finds a user by exact email, sent in the body (`{"email": "..."}`) so it stays out of URLs. Answers `{"items": [...]}` | read |
| `POST /users/search` | Lists users, oldest first. Optional, in the body: `query` (up to 100 characters, matched anywhere in the email address or names, ignoring case), `status`, `limit` (1 to 200, default 50) and `cursor` (the previous answer's `next`). Answers `{"items": [...], "next": ...}` | read |
| `PATCH /users/{id}` | Changes `firstName`, `lastName`, `language` or `email` (JSON merge patch: `null` clears a name or the language). Answers the user | manage |
| `DELETE /users/{id}` | Erases the user. Answers 204 | manage |
| `POST /users/{id}/disable`, `/enable` | Disabling refuses sign-in, ends sessions, revokes tokens and voids links. Enabling restores sign-in only | manage |
| `GET /users/{id}/sessions`, `POST /users/{id}/sessions/end` | Lists the user's sessions; ends them all and revokes the user's tokens | read, manage |
| `GET /audit-events` | The tenant's audit events, newest first. Optional: `userId`, `action` (an event code), `since` (ISO 8601), `limit` (1 to 200, default 50) and `cursor` (the previous answer's `next`). Answers `{"items": [...], "next": ...}` | `admin.audit.read` |
| `POST /users/{id}/action-email` | Emails a link. `actions`: `["verify_email", "set_password"]` (an invitation), `["set_password"]` or `["verify_email"]`. Optional: `clientId` and one of its `redirectUri`s (else its home URL) to return to afterwards, and `lifetimeSeconds` (up to 30 days) | manage |
| `GET /clients`, `GET /clients/{id}` | Lists the tenant's clients, reads one. `{id}` is the `id` in answers, not the client id | `admin.clients.manage` |
| `POST /clients` | Creates a client: `clientId`, `displayName`, `type` (`public`, `confidential`, `service`, `api`), `redirectUris`, `postLogoutRedirectUris`, `homeUri`, `scopes`. Answers 201, with `clientSecret` shown this once | `admin.clients.manage` |
| `PATCH /clients/{id}` | Changes `displayName`, `redirectUris`, `postLogoutRedirectUris`, `homeUri` or `scopes` (merge patch; lists are replaced whole) | `admin.clients.manage` |
| `DELETE /clients/{id}` | Deletes the client, its grants and its tokens. Answers 204 | `admin.clients.manage` |
| `POST /clients/{id}/secret` | Replaces the secret at once and revokes the client's own tokens: introspection and the admin API refuse them, while an API that validates JWTs on its own accepts them until they expire. Answers the client with its new `clientSecret` | `admin.clients.manage` |
| `GET /scopes`, `GET /scopes/{id}`, `POST /scopes`, `PATCH /scopes/{id}`, `DELETE /scopes/{id}` | The tenant's API scopes: `name`, `displayName`, `description`, `resources`. The name is fixed | `admin.clients.manage` |
| `GET /tenants`, `GET /tenants/{id}` | Lists tenants by id (`limit`, `cursor`), reads one | `admin.tenants.manage` |
| `POST /tenants` | Creates a tenant and invites its first administrator: `slug`, `displayName`, `signUp` (`closed` or `open`), `administrator` (`email`, `firstName`, `lastName`, `language`). Answers 201 | `admin.tenants.manage` |
| `PATCH /tenants/{id}` | Changes `displayName`, `signUp` or `status` (`active`, `suspended`) | `admin.tenants.manage` |

Users have a `status`: `invited` (no password yet), `active` or `disabled`. Errors are problem details (RFC 9457) with a
stable `code`, such as `user.email_taken` (with the existing user's `userId`), `user.not_found` or `validation_failed`.
The API's JSON doesn't depend on the host app's settings, and it refuses unknown members and `null` in lists. Answers are
never cached (`Cache-Control: no-store`).

- A given `id` must be free on the whole server, not only in the tenant (`user.id_taken` otherwise).
- The API reads AuthServer's own administrators but doesn't change or erase them (`user.protected`): the console does.
- `PATCH` takes `application/json` or `application/merge-patch+json`. A member left out stays as it is.
- A new email address is unverified: the user name follows it, the user's sessions, tokens and pending links end, and they sign
  in again once they verify it. Send them a `verify_email` link. Another user's address answers `user.email_taken`.
- Erasing a user ends their sessions, deletes their grants, tokens, links, claims and logins, and wipes their row. The row stays,
  so their id never becomes anyone else's `sub` (`user.id_taken`); their email address is free for a new account. From then on
  the API answers `user.not_found`. Erase what your product keeps under their `sub` too.
- The API never grants an admin scope (`validation_failed`), and leaves a client that holds one, itself included, to the console
  (`client.protected`). When the console gives a client its first admin scope, it replaces the client's secret and shows the
  new one once, so a secret the API returned never calls the admin API. A public client has no secret to replace (`client.no_secret`). An API scope that a client is allowed
  isn't deleted (`api_scope.in_use`, with the `clientIds`): take it off those clients first. Other codes: `client.not_found`,
  `client.id_taken`, `api_scope.not_found`, `api_scope.name_taken`, `tenant.not_found`, `tenant.slug_taken`.
- `admin.tenants.manage` works only at `/t/system/api/admin/v1`. The operators' tenant stays active and closed to sign-up.
- To invite a user who registered themselves but never verified their address, send both actions, not `verify_email` alone:
  setting the password replaces any password chosen before the address was verified.

### Audit events

Each tenant records what happens to its accounts and settings ([ADR-0006](docs/adr/0006-audit-events.md)): sign-ins and why
they failed, lockouts, sign-outs, sessions ended, registrations, links issued and used, sign-ins to apps, revocations, and
changes made through the console or the admin API. Each event says who acted (a user, a service client, an operator, an
operators' service client, `anonymous` or `system`), on what, from which IP address, and with which client. Events hold ids and codes, never an email
address, a name or anything a person typed. The database refuses to change or delete them. Read them in the console's
**Audit** page or with `GET /audit-events`. They're kept until retention arrives with roadmap step 5 (one year by default).

A service client can also get tokens for your own APIs: give it their API scopes. Its tokens' `sub` is its client id, and
AuthServer refuses client ids that are GUIDs, as users' ids are. An API that accepts both tells a service's token by `sub`
being equal to `client_id`.

## Tests

```bash
dotnet test
```

The integration tests and the contract suite start PostgreSQL in Docker through Testcontainers.

[CI](.github/workflows/ci.yml) runs on every pull request and on `main`: the build (warnings are errors), `dotnet format
--verify-no-changes`, a check that the migrations match the model, and the tests.

## Contract suite

`tests/AuthServer.ContractTests` checks what a product relies on, over HTTP only ([ADR-0008](docs/adr/0008-contract-suite.md)):
discovery and signing keys, client credentials, revocation and introspection, every admin API endpoint with its status codes,
problem codes and the members products read, and the audit events of its own calls. It reads the members it needs and ignores the
others, so a server that only adds passes. `dotnet test` runs it against the real host, started in-process.

To check a server of yours, run it from a checkout of the version you deploy. To check that an upgrade changes nothing your
product uses, run the suite of the version your product was built against on the version you're moving to.

```bash
export AUTHSERVER_CONTRACT_URL=https://idp.staging.example.com
export AUTHSERVER_CONTRACT_TENANT=contract
export AUTHSERVER_CONTRACT_CLIENT_ID=contract-suite
export AUTHSERVER_CONTRACT_CLIENT_SECRET=<the client's secret, from your secret store>
dotnet test --project tests/AuthServer.ContractTests
```

| Variable | What it is |
| --- | --- |
| `AUTHSERVER_CONTRACT_URL` | The server's address. Without it, the suite starts its own server. |
| `AUTHSERVER_CONTRACT_TENANT` | A tenant for the suite alone. Required with the URL; `system` is refused. |
| `AUTHSERVER_CONTRACT_CLIENT_ID`, `AUTHSERVER_CONTRACT_CLIENT_SECRET` | A service client of that tenant with `admin.users.manage`, `admin.audit.read` and `admin.clients.manage`, made in its console. |
| `AUTHSERVER_CONTRACT_OPERATOR_CLIENT_ID`, `AUTHSERVER_CONTRACT_OPERATOR_CLIENT_SECRET` | Optional: a service client of the `system` tenant with `admin.tenants.manage`. Without it, the tenants tests are skipped. |

- **Use a staging server and a tenant of its own.** The suite creates users at `example.test` addresses, and clients and API scopes
  whose names start with `contract-`. It erases the users and deletes the clients and scopes when each test ends, but erased users
  keep their row and their audit events stay. With the operators' client, it also creates tenants named `contract-…` and leaves them
  suspended: tenants aren't deleted.
- **Emails go to `example.test`,** which never receives mail. Point the server's SMTP settings at a mail sink, such as Mailpit. A server
  in Development without SMTP settings writes emails, links included, to its log: use that only on your own machine.
- **Use `https`.** The suite sends its secrets in its requests, so it takes `http` only for a server on the same machine, and it follows
  no redirects.
- **Its output holds no secret.** An error about a variable names the variable, never its value, and a failure message that shows a
  body hides its tokens and client secrets.

## Database migrations

```bash
dotnet tool restore
dotnet ef migrations add <Name> --project src/AuthServer.EntityFrameworkCore
```

## Configuration

All settings live under `AuthServer` unless noted.

| Setting | Purpose |
| --- | --- |
| `ConnectionStrings:AuthServer` | PostgreSQL connection string. |
| `Database:ApplyMigrationsOnStartup` | Migrate at startup. Fine for development and single instances; run migrations separately otherwise. |
| `Credentials:Mode` | `Certificates` (default, required in production), `Development` (self-signed, local only) or `Ephemeral` (tests). |
| `Credentials:Encryption:Path` / `Password` | PFX used to encrypt authorization codes and refresh tokens. Signing keys aren't configured: each tenant gets its own, below. |
| `Bootstrap:Email` / `Password` | The operators' first administrator, in the `system` tenant, created only when there is none. Remove it once you have one. |
| `Smtp:Host`, `Port`, `Security`, `UserName`, `Password`, `FromAddress`, `FromName` | Outgoing email. `Security` is `StartTls`, `SslOnConnect` or `None`. |
| `AccessTokenLifetime`, `RefreshTokenLifetime` | Defaults: 1 hour, 14 days. |
| `SessionLifetime` | How long a session lasts unused, on the server and in its cookie. Default: 8 hours. |
| `EmailVerificationLifetime` | How long an email confirmation link works. Default: 1 day. |
| `InvitationLifetime`, `PasswordResetLifetime` | How long an invitation link and a link to set a new password work, unless the admin API asks for another lifetime. Defaults: 7 days, 1 hour. At most 30 days. |
| `PublicOrigin` | The server's public address, such as `https://id.example.com` (with the app's path base, if any). Emailed links are built from it. Required outside Development; there, unset means the request's host. |
| `DataProtection:Certificate:Path` / `Password` | Not under `AuthServer`, and read by the standalone server only. PFX that encrypts the Data Protection key ring in the database. Required in the `Certificates` mode: the server refuses to start without it. |

Each tenant's token signing key (RSA, RS256) is made by the server when the tenant first needs it. It's stored in the
database, encrypted with ASP.NET Core Data Protection. The standalone server keeps Data Protection's key ring in the
same database (`auth.data_protection_keys`), so every instance shares it.

Before production:

- Set `AuthServer:PublicOrigin` (the server won't start without it outside Development), so emailed links never follow a
  forged `Host` header. Set `AllowedHosts` to the server's host name too: the issuer is built from the request's host.
- Behind a reverse proxy, configure forwarded headers: audit events record the client's address as ASP.NET Core sees it
  (`HttpContext.Connection.RemoteIpAddress`).
- Connect as a role that owns the `auth` schema but is neither a superuser nor `BYPASSRLS`
  ([deploy/postgres/init](deploy/postgres/init/01-authserver.sql) shows the statements for local runs; use a password of
  your own). PostgreSQL row-level security keeps each tenant's rows apart, and the server refuses to start as a role that
  would skip it, or when a tenant table lacks its policy.
- Use Npgsql's own connection pool, or a pooler in session mode. Not a transaction- or statement-mode pooler, and not
  `No Reset On Close=true`: the server sets the tenant on each connection it opens.
- Back up the Data Protection key ring (`auth.data_protection_keys`) with the database and its certificate. Without them,
  the tenants' signing keys can't be read and every tenant's requests fail. To start over, delete the rows of
  `auth.signing_keys` as a superuser and restart: each tenant gets a new key, and the tokens issued before stop validating.

## Run it inside another app

```csharp
builder.Services.AddAuthServer(builder.Configuration.GetSection("AuthServer"));
builder.Services.AddAuthServerEntityFrameworkCore(connectionString);
builder.Services.AddDataProtection()                     // the app's choice; the key ring must persist
    .PersistKeysToDbContext<AuthServerDbContext>();
// ...
await app.Services.InitializeAuthServerAsync();          // the system tenant and its first administrator
app.UseAuthServerTenancy();                              // before UseRouting()
app.UseRouting();
app.UseAuthentication();
app.UseAuthorization();
app.MapRazorPages();
app.MapAuthServer();
```

The server registers only named schemes and policies, never the app's defaults. Its URLs live under `/t/<tenant>`
(pages under `/Auth`, endpoints under `/connect`) and its tables in the `auth` schema, so it can share a process and a
database with an app that has its own sign-in. `UseAuthServerTenancy()` handles only `/t/…`: the app's other requests
pass through untouched. Outside a tenant, the server's endpoints (`/connect`, `/api/admin`) and pages (`/Auth`) step aside for the
app's own routes on the same paths; only the error page stays, for the app's exception handler. Inside a tenant, none of the app's
routes answer, its catch-alls and fallbacks included.
The admin API reads its own JSON, with its own serializer options, and authenticates with the named scheme `AuthServer.AdminApi`. Call `UseRouting()`,
`UseAuthentication()` and `UseAuthorization()` yourself, after it: otherwise `WebApplication` adds them first, and the
server refuses `/t/` requests. The server doesn't configure Data Protection, since that's app-wide; its signing keys need
the key ring to survive restarts, and to be encrypted in production. If the app uses ASP.NET Core Identity for its own users,
its security stamp validators and their settings stay its own: the server's check uses `SecurityStampValidatorOptions` named
`AuthServer.Session`, and signing out of the server never touches Identity's other cookies.

AuthServer's database context tries an operation again when PostgreSQL refuses it for a conflict with another transaction (a
serialization failure or a deadlock). So don't call AuthServer's services inside a transaction of your own on `AuthServerDbContext`,
or inside a `TransactionScope`: EF Core refuses a retrying strategy's operations there.

Emailed links carry their secret in the URL. Keep `Microsoft.AspNetCore` logging at `Warning` (the standalone server's
default): at `Information`, ASP.NET Core logs every request's URL. HTTP logging, tracing and proxies that record full URLs
would keep them as well.

Issues and pull requests are welcome.
