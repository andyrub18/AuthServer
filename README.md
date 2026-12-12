# AuthServer

An OpenID Connect server for .NET 10, built on [OpenIddict](https://documentation.openiddict.com/) for the protocol and
ASP.NET Core Identity for accounts. It is meant to be reused across products: apps talk to it only through standard
OpenID Connect, and it ships as a library that runs either as its own service or inside another app.

**Status:** early. Users sign in with the authorization code flow (PKCE required) and get refresh tokens. There are
self-registration with email confirmation, lockout, userinfo and logout, plus admin pages for clients, API scopes and
users. Multi-tenancy, an admin API, MFA and external identity providers are next.

## Layout

| Project | What it holds |
| --- | --- |
| `src/AuthServer.Core` | Users, client and scope administration, email sending. No ASP.NET dependency. |
| `src/AuthServer.EntityFrameworkCore` | The database (PostgreSQL), in its own `auth` schema, and its migrations. |
| `src/AuthServer.AspNetCore` | The OpenID Connect endpoints, sign-in and admin pages, `AddAuthServer()` / `MapAuthServer()`. |
| `src/AuthServer.Host` | The standalone server: configuration and startup only. |
| `tests/AuthServer.Tests` | Unit tests. |
| `tests/AuthServer.IntegrationTests` | End-to-end tests against the real host and a PostgreSQL container. |

## Run it locally

You need the .NET 10 SDK and Docker.

```bash
docker compose up -d                       # PostgreSQL on localhost:5432
dotnet user-secrets set "AuthServer:Bootstrap:Password" "<a password>" --project src/AuthServer.Host
dotnet run --project src/AuthServer.Host   # https://localhost:7028
```

The database is migrated at startup in Development. The first start creates an administrator, `admin@localhost`, with
the password you set. Sign in, open **Administration**, and create an API scope and a client for your app.

Without an SMTP server, emails (such as confirmation links) are written to the console in Development.

## Connect an app

Discovery document: `https://localhost:7028/.well-known/openid-configuration`.

- Use the authorization code flow with PKCE. Public clients (SPA, mobile) have no secret. Confidential clients
  (server-side apps) get one when they are created.
- Scopes: `openid`, `profile`, `email` and `offline_access` (refresh tokens), plus your API scopes.
- Access tokens are signed JWTs (not encrypted). APIs validate them against the published keys, with the API scope's
  resource as the audience. Any standard JWT library works; no shared secret is needed.

## Tests

```bash
dotnet test
```

The integration tests start PostgreSQL in Docker through Testcontainers.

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
| `Credentials:Signing:Path` / `Password` | PFX used to sign tokens. |
| `Credentials:Encryption:Path` / `Password` | PFX used to encrypt authorization codes and refresh tokens. |
| `Bootstrap:Email` / `Password` | First administrator, created only when there is none. Remove it once you have one. |
| `Smtp:Host`, `Port`, `Security`, `UserName`, `Password`, `FromAddress`, `FromName` | Outgoing email. `Security` is `StartTls`, `SslOnConnect` or `None`. |
| `AccessTokenLifetime`, `RefreshTokenLifetime`, `SessionLifetime` | Defaults: 1 hour, 14 days, 8 hours. |

Before production:

- Set `AllowedHosts` to the server's host name. The issuer and emailed links are built from the request's host.
- Behind a reverse proxy, configure forwarded headers.
- Persist ASP.NET Core Data Protection keys if you run more than one instance.

## Run it inside another app

```csharp
builder.Services.AddAuthServer(builder.Configuration.GetSection("AuthServer"));
builder.Services.AddAuthServerEntityFrameworkCore(connectionString);
// ...
app.MapRazorPages();
app.MapAuthServer();
```

The server registers only named schemes and policies, never the app's defaults. Its pages live under `/Auth` and its
tables in the `auth` schema, so it can share a process and a database with an app that has its own sign-in.

Issues and pull requests are welcome.
