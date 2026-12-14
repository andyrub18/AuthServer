# AuthServer

An OpenID Connect server for .NET 10, built on [OpenIddict](https://documentation.openiddict.com/) for the protocol and
ASP.NET Core Identity for accounts. It is meant to be reused across products: apps talk to it only through standard
OpenID Connect, and it ships as a library that runs either as its own service or inside another app.

**Status:** early. Users sign in with the authorization code flow (PKCE required) and get refresh tokens. There are
self-registration with email confirmation by single-use links, lockout, userinfo and logout, plus admin pages for clients,
API scopes and users. Sessions live on the server: users see theirs and can sign out everywhere, and administrators can
end a user's sessions. One server hosts many tenants, each a separate identity provider with its own issuer, users,
clients and signing key. Invitations, password resets, an admin API, MFA and external identity providers are next.

## Layout

| Project | What it holds |
| --- | --- |
| `src/AuthServer.Core` | Users, sessions, emailed links, client and scope administration, email sending. No ASP.NET dependency. |
| `src/AuthServer.EntityFrameworkCore` | The database (PostgreSQL), in its own `auth` schema, and its migrations. |
| `src/AuthServer.AspNetCore` | The OpenID Connect endpoints, sign-in and admin pages, `AddAuthServer()` / `MapAuthServer()`. |
| `src/AuthServer.Host` | The standalone server: configuration and startup only. |
| `tests/AuthServer.Tests` | Unit tests. |
| `tests/AuthServer.IntegrationTests` | End-to-end tests against the real host and a PostgreSQL container. |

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

A tenant's administrator manages its clients, API scopes and users. Making a new tenant's first administrator comes
with invitations (roadmap step 3). Until then, try an app in the `system` tenant.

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
- Scopes: `openid`, `profile`, `email` and `offline_access` (refresh tokens), plus your API scopes.
- Access tokens are signed JWTs (not encrypted). APIs validate them against the published keys, with the API scope's
  resource as the audience. Any standard JWT library works; no shared secret is needed.
- ID tokens carry `sid`, the id of the user's session on the server, and `auth_time`, when they signed in.
- Signing out (`/connect/logout` or the account page) ends that session. Refresh tokens are offline access: they keep
  working until they expire, the user signs out everywhere, their password changes, or an administrator ends their sessions.

## Tests

```bash
dotnet test
```

The integration tests start PostgreSQL in Docker through Testcontainers.

[CI](.github/workflows/ci.yml) runs on every pull request and on `main`: the build (warnings are errors), `dotnet format
--verify-no-changes`, a check that the migrations match the model, and the tests.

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
| `DataProtection:Certificate:Path` / `Password` | Not under `AuthServer`, and read by the standalone server only. PFX that encrypts the Data Protection key ring in the database. Required in the `Certificates` mode: the server refuses to start without it. |

Each tenant's token signing key (RSA, RS256) is made by the server when the tenant first needs it. It's stored in the
database, encrypted with ASP.NET Core Data Protection. The standalone server keeps Data Protection's key ring in the
same database (`auth.data_protection_keys`), so every instance shares it.

Before production:

- Set `AllowedHosts` to the server's host name. The issuer and emailed links are built from the request's host.
- Behind a reverse proxy, configure forwarded headers.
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
pass through untouched, and the server's own pages and endpoints answer 404 outside a tenant. Call `UseRouting()`,
`UseAuthentication()` and `UseAuthorization()` yourself, after it: otherwise `WebApplication` adds them first, and the
server refuses `/t/` requests. The server doesn't configure Data Protection, since that's app-wide; its signing keys need
the key ring to survive restarts, and to be encrypted in production. If the app uses ASP.NET Core Identity for its own users,
its security stamp validators and their settings stay its own: the server's check uses `SecurityStampValidatorOptions` named
`AuthServer.Session`, and signing out of the server never touches Identity's other cookies.

Emailed links carry their secret in the URL. Keep `Microsoft.AspNetCore` logging at `Warning` (the standalone server's
default): at `Information`, ASP.NET Core logs every request's URL. HTTP logging, tracing and proxies that record full URLs
would keep them as well.

Issues and pull requests are welcome.
