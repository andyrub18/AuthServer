# AuthServer

An OpenID Connect server for .NET 10, built on [OpenIddict](https://documentation.openiddict.com/) for the protocol and
ASP.NET Core Identity for accounts. It is meant to be reused across products: apps talk to it only through standard
OpenID Connect, and it ships as a library that runs either as its own service or inside another app.

**Status:** early. Users sign in with the authorization code flow (PKCE required) and get refresh tokens. There are
self-registration, whose single-use emailed link confirms the address and sets the password, invitations, lockout, userinfo
and logout, plus admin pages for clients, API scopes and users. Users reset a forgotten password, get a new confirmation link by signing in, and change
their own password and email address. Sessions live on the server: users see theirs and can sign out everywhere, and
administrators can end a user's sessions. Products' back ends manage their users, clients and API scopes through an admin API,
as service clients, and the operators' service clients manage tenants.
Users can sign in with a passkey, or add an authenticator app, with recovery codes. A second factor can be required of all
of a tenant's users, or of one of them.
New passwords are checked against a list of common ones, and each tenant sets their shortest length. Failed sign-ins are limited
per account and per IP address.
A tenant's users can sign in with the account they have at work: in Microsoft Entra ID, Google Workspace, another OpenID Connect or
SAML 2.0 provider, Active Directory or another LDAP directory.
Each tenant keeps an append-only record of sign-ins, failures and changes, which its administrators read.
Pages and emails speak English, French and Haitian Creole, in each tenant's look, and tenants may write their own emails.
One server hosts many tenants, each a separate identity provider with its own issuer, users, clients and signing key.
It runs from a container image, and a seed file can create tenants, clients and users at startup, as test and development
environments need.
A tenant's directory, such as Entra ID, can create, change and disable its users with SCIM.

## Layout

| Project | What it holds |
| --- | --- |
| `src/AuthServer.Core` | Users, sessions, emailed links, client and scope administration, tenant settings, email templates and sending, the emails' texts. No ASP.NET dependency. |
| `src/AuthServer.EntityFrameworkCore` | The database (PostgreSQL), in its own `auth` schema, and its migrations. |
| `src/AuthServer.AspNetCore` | The OpenID Connect endpoints, sign-in and admin pages and their texts, `AddAuthServer()` / `MapAuthServer()`. |
| `src/AuthServer.Host` | The standalone server: configuration and startup only. |
| `tests/AuthServer.Tests` | Unit tests. |
| `tests/AuthServer.IntegrationTests` | End-to-end tests against the real host and a PostgreSQL container. |
| `tests/AuthServer.ContractTests` | The contract suite: what products rely on, over HTTP only. Runs against the real host, or against your server. |
| `Dockerfile` | The standalone server's container image. |
| `deploy/` | The database role for local runs (`postgres/init`), and the contract suite's seed file (`seed/`). |

## Run it locally

You need the .NET 10 SDK and Docker.

```bash
docker compose up -d                       # PostgreSQL on localhost:5432, with the authserver role and database
dotnet user-secrets set "AuthServer:Bootstrap:Password" "<a password>" --project src/AuthServer.Host   # 15 characters or more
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
  erase themselves, or change their own email address. Changing another administrator's email address, sending them a link,
  disabling or erasing them asks for your own password, each time, and so does inviting an administrator; a wrong one counts
  toward your lockout ([ADR-0011](docs/adr/0011-administrator-takeover-safeguards.md),
  [ADR-0012](docs/adr/0012-password-to-invite-an-administrator.md)). Like any lockout, it also keeps your apps from signing
  you in or renewing your tokens until it ends.
- If a link's email can't be sent, the user's page says so, and the unsent link is deleted; for an invitation, the user is
  created and their page sends it again ([ADR-0013](docs/adr/0013-when-a-link-email-cannot-be-sent.md),
  [ADR-0014](docs/adr/0014-self-service-account-pages.md)).
- When someone else changes a user's verified email address, in the console or through the admin API, the old address gets a
  short email saying so. It names neither the new address nor who changed it, and holds no link. An unverified old address gets
  nothing.
- A client's page replaces its secret (the old one stops at once, with the tokens the client got for itself) and
  deletes it (with its grants and tokens). An API scope's page deletes it once no client is allowed it. The console
  manages clients that hold admin API scopes; the admin API doesn't.
- **Tenant** sets the tenant's languages, accent color, logo and email sender name, and **Email templates** its own emails
  (see "Languages, branding and email templates"). Removing the logo and going back to AuthServer's template each ask for a
  confirmation. The console itself stays in English.

Users manage their own account at `/t/<tenant>/Auth` ([ADR-0014](docs/adr/0014-self-service-account-pages.md)):

- **Forgot your password?**, on the sign-in page, gives every address the same answer, whether an account has it or not.
  A verified address gets a link to set a new password; an unverified one, or an invited user's, gets the link that also
  confirms it. Either works for `PasswordResetLifetime` (1 hour). The link is issued during the request, and its email sent
  in the background: emails still waiting when the server stops are lost, and the user asks again. A user whose address a directory gave,
  and nobody has proven, gets no email (see "Provisioning users from a directory (SCIM)").
- **Create an account**, where the tenant opened sign-up, asks for the user's names and email address, not a password
  ([ADR-0019](docs/adr/0019-registration-sets-the-password-through-its-link.md)). The emailed link confirms the address and
  sets the password, so only whoever holds the inbox ever chooses one. It works for `EmailVerificationLifetime` (1 day); until
  it's used, the account is `invited`. A user whose email didn't arrive, or who lost it, uses "Forgot your password?", which
  sends a link that does the same; the page says when the email couldn't be sent. An address already taken is said, with a
  link to "Forgot your password?".
- Signing in with the right password to an account whose address isn't confirmed, such as one an administrator changed,
  sends a new confirmation link, unless the user's directory gave the address: then the page tells them to ask their administrator.
- **Change your password** asks for the current one. Every other browser, and the apps that stay signed in for the user, are
  signed out; this browser stays signed in. A copy of its cookie taken before the change stops working at once: using it
  ends this browser's session too, and the user signs in again.
- **Change your email address** asks for the current password, then sends a link to the new address. The address changes
  only when that link is opened, within `EmailChangeLifetime` (1 day): the user is then signed out everywhere, and a verified
  old address gets the short email above. Whether another account has the new address is said only to whoever opens the link.
- A wrong current password counts toward the lockout. Users get at most one link of each kind they ask for per
  `LinkRequestInterval` (5 minutes); links that administrators send don't wait.

Repeated attempts are held back in three ways ([ADR-0022](docs/adr/0022-one-attempt-counted-at-a-time.md),
[ADR-0023](docs/adr/0023-rate-limits-and-one-answer-for-refused-sign-ins.md),
[ADR-0024](docs/adr/0024-password-policy.md)):

- **Lockout:** five failed attempts in a row lock an account for 5 minutes, wherever they come from.
- **At most 100 wrong passwords in a row:** then the password is blocked, and even the right one is refused, until a link sets a new
  one (see "Passwords").
- **Rate limits**, under `AuthServer:RateLimits` (see "Configuration"): failed sign-ins and password checks at once per IP address,
  sign-in attempts per typed email address, and "forgot password" and registration forms per IP address. Past a limit the page
  answers 429, with a `Retry-After` header and "Too many attempts. Try again in a few minutes.", even to the right password.

The sign-in page gives every failure the same text, after the same work: an unknown address, a wrong password, and a disabled or
locked account, and a blocked password. So a user whose account is locked, or whose password is blocked, reads "Invalid email or
password", with the advice to wait a few minutes or to set a new password. The tenant's audit events say what happened.

The compose file creates PostgreSQL's `authserver` role on a new volume only. If you have a volume from an earlier
version, remove it once: `docker compose down -v`.

Without an SMTP server, emails (such as confirmation links) are written to the console in Development.

## Run it in a container

The [Dockerfile](Dockerfile) builds the standalone server ([ADR-0009](docs/adr/0009-container-image-and-seeding.md)). The image
runs as a non-root user, holds no secret and no Development settings, and is configured by environment variables (`__` stands
for `:`). It isn't published to a registry yet: build it from the version you deploy.

```bash
docker build --tag authserver .
```

- **HTTPS, always.** OpenIddict accepts HTTPS requests only, and AuthServer never turns that off. Either the container serves
  HTTPS on port 8443 with a certificate you mount (`ASPNETCORE_HTTPS_PORTS=8443`, `Kestrel__Certificates__Default__Path`, and
  `Kestrel__Certificates__Default__KeyPath` for PEM files or `__Password` for a PFX), or a TLS proxy in front forwards to HTTP on
  port 8080. Then name the proxy: `ForwardedHeaders__KnownProxies__0=10.0.0.5`, or its network:
  `ForwardedHeaders__KnownNetworks__0=10.0.0.0/8`. The server applies `X-Forwarded-Proto` and `X-Forwarded-For` from those
  addresses only. With two proxies in a row, such as a CDN and a load balancer, name both and set
  `ForwardedHeaders__ForwardLimit=2`. The server refuses to start with `ASPNETCORE_FORWARDEDHEADERS_ENABLED`, which some guides suggest, or with a
  network that takes in every address (`0.0.0.0/0`, `::/0`): either would trust those headers from anyone, so any client could
  claim HTTPS or another address.
- **Host names:** set `AuthServer__PublicOrigin` to the server's address, and `AllowedHosts` to its host name
  (`AllowedHosts=id.example.com`; several are separated by `;`). Tokens' issuer comes from the request's host, and the image's
  `AllowedHosts` takes any.
- **Probes:** `/health/live` answers `Healthy` while the process runs. `/health/ready` answers `Healthy` once startup is done and
  the database answers, `Unhealthy` (503) otherwise. Both answer on either port, never redirect, and say nothing more. The image
  has no shell, so it has no Docker `HEALTHCHECK`: point your orchestrator's probes at these.
- **Database:** connect as a role made as [deploy/postgres/init](deploy/postgres/init/01-authserver.sql) shows, never a
  superuser. `Database__ApplyMigrationsOnStartup=true` migrates at startup; with several instances, migrate from one first.
- **Keys:** in production, mount the PFX files of `AuthServer__Credentials__Encryption__Path` and
  `DataProtection__Certificate__Path`, with their passwords. `AuthServer__Credentials__Mode=Ephemeral` is for tests: its keys,
  and every token, end with the container.
- **Email:** outside Development, the server refuses to send without SMTP settings (`AuthServer__Smtp__Host` and the rest). In
  tests, use a mail sink such as Mailpit.
- **Data:** a seed file creates tenants, clients and users at startup. See "Seeding".

A product's tests can start the image as they'd start another identity provider: seeded, with a throwaway certificate trusted by
the test run alone. `PublicOrigin` must name the address before startup, so bind a fixed port. With Testcontainers 4:

```csharp
using var key = RSA.Create(2048);
var request = new CertificateRequest("CN=localhost", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
var names = new SubjectAlternativeNameBuilder();
names.AddDnsName("localhost");
names.AddIpAddress(IPAddress.Loopback); // Testcontainers' readiness probe calls 127.0.0.1
request.CertificateExtensions.Add(names.Build());
using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(1));

// Trusts this certificate and nothing else: use it for the test's HTTP clients and the OpenID Connect handler's backchannel.
HttpMessageHandler TrustingHandler() => new SocketsHttpHandler
{
    SslOptions = { CertificateChainPolicy = new X509ChainPolicy
    {
        TrustMode = X509ChainTrustMode.CustomRootTrust,
        CustomTrustStore = { X509CertificateLoader.LoadCertificate(certificate.RawData) },
    } },
};

var webSecret = Guid.NewGuid().ToString("N");
var authServer = new ContainerBuilder("authserver:<version>")
    .WithNetwork(network) // with your PostgreSQL and mail sink
    .WithPortBinding(8443, 8443)
    .WithResourceMapping(Encoding.UTF8.GetBytes(certificate.ExportCertificatePem()), FilePath.Of("/tls/cert.pem"))
    .WithResourceMapping(Encoding.UTF8.GetBytes(key.ExportPkcs8PrivateKeyPem()), FilePath.Of("/tls/key.pem"))
    .WithResourceMapping(File.ReadAllBytes("seed.json"), FilePath.Of("/seed/seed.json"))
    .WithEnvironment("ASPNETCORE_HTTPS_PORTS", "8443")
    .WithEnvironment("Kestrel__Certificates__Default__Path", "/tls/cert.pem")
    .WithEnvironment("Kestrel__Certificates__Default__KeyPath", "/tls/key.pem")
    .WithEnvironment("AuthServer__PublicOrigin", "https://localhost:8443")
    .WithEnvironment("AuthServer__Seed__Path", "/seed/seed.json")
    .WithEnvironment("WEB_CLIENT_SECRET", webSecret) // seed.json's "${WEB_CLIENT_SECRET}"
    // and: ConnectionStrings__AuthServer, Database__ApplyMigrationsOnStartup, AuthServer__Credentials__Mode=Ephemeral, AuthServer__Smtp__…
    .WithWaitStrategy(Wait.ForUnixContainer().UntilHttpRequestIsSucceeded(probe => probe
        .ForPort(8443).ForPath("/health/ready").UsingTls().UsingHttpMessageHandler(TrustingHandler())))
    .Build();
```

## Seeding

A seed file creates, at startup, the tenants, API scopes, clients and users it lists that don't exist yet
([ADR-0009](docs/adr/0009-container-image-and-seeding.md)). Name it in `AuthServer:Seed:Path`: the standalone server reads it, and
so does an app that calls `InitializeAuthServerAsync`.

```json
{
  "tenants": [
    {
      "slug": "acme",
      "displayName": "Acme",
      "signUp": "closed",
      "scopes": [{ "name": "orders-api", "displayName": "Orders API" }],
      "clients": [
        {
          "clientId": "acme-web", "displayName": "Acme", "type": "confidential", "secret": "${ACME_WEB_SECRET}",
          "redirectUris": ["https://app.acme.test/signin-oidc"], "postLogoutRedirectUris": ["https://app.acme.test/signout-callback-oidc"],
          "scopes": ["orders-api"]
        },
        { "clientId": "acme-back-end", "displayName": "Acme back end", "type": "service", "secret": "${ACME_BACK_END_SECRET}", "scopes": ["admin.users.manage"] }
      ],
      "users": [
        {
          "id": "0193a0e2-7c1d-7c4e-9a51-3f5b2d1e8c07", "email": "admin@acme.test", "firstName": "Ada", "lastName": "Admin",
          "language": "fr", "password": "${ACME_ADMIN_PASSWORD}", "emailVerified": true, "administrator": true
        },
        { "email": "reader@acme.test", "firstName": "Rex" }
      ]
    },
    {
      "slug": "system",
      "clients": [{ "clientId": "operators", "displayName": "Operators", "type": "service", "secret": "${OPERATORS_SECRET}", "scopes": ["admin.tenants.manage"] }]
    }
  ]
}
```

- **It creates what's missing and changes nothing else.** A tenant is found by its slug, an API scope by its name, a client by
  its client id, and a user by email address in their tenant, or by their `id` when the file gives one. What exists stays as it
  is, whatever the file says, and isn't checked against the file again: change it in the console or through the admin API.
  Nothing is deleted. An item added to the file is created at the next start. Each item created records its usual audit event,
  by the system.
- **What's missing is created again, even when someone deleted it** ([ADR-0010](docs/adr/0010-seeding-and-tenants-changes.md)).
  A client or an API scope deleted, or a user erased, while the file still lists it comes back at the next start, with the file's
  secret and data. The exception is a user the file gives an `id`: once erased, they stay erased, since ids are never reused, and
  each start logs a warning until the file drops them. So take an item out of the file before you delete it, and replace a leaked
  secret in the console rather than deleting the client. Once its items exist, a file can lose them, and the environment their
  variables: every variable the file names must be set at every start.
- **Secrets and passwords come from the environment.** A `secret` or `password` written `"${NAME}"`, the whole value, is the
  environment variable `NAME`, read at startup; an unset one stops the server. Written out in the file, a secret or password is
  refused outside the Development and Testing environments. A client's secret has at least 32 characters (a GUID's hex digits
  will do). A public client has none; every other type has one.
- **What it holds:**
  - tenants: `slug`, `displayName`, `signUp` (`closed`, the default, or `open`), and `theme`, one of the server's (see "Themes"). The
    `system` tenant takes clients and users, its administrators being the operators, but not settings.
  - API scopes: `name`, `displayName`, `description`, `resources`.
  - clients: `clientId`, `displayName`, `type` (`public`, `confidential`, `service` or `api`), `secret`, `redirectUris`,
    `postLogoutRedirectUris`, `homeUri`, `scopes`. A client's scopes are the file's or the tenant's; service clients may hold admin
    scopes, as in the console.
  - users: an optional `id`, which becomes their `sub` and must not belong to another tenant's user, `email`, `firstName`, `lastName`,
    `language`, an optional `password`, `emailVerified`, `administrator`. A user signs in only with a verified address.
    `emailVerified` stands for the proof a confirmation link gives, so an administrator's password link may then greet the user
    by name. A user with a `password` needs `"emailVerified": true`, or startup stops
    ([ADR-0020](docs/adr/0020-seeded-passwords-need-a-verified-address.md)): a password set before the address is proven would
    keep working once its owner confirms it. Writing both vouches that the address belongs to whoever the password is for, so
    give a password only to accounts you run yourself, such as test or bootstrap accounts, and invite everyone else. A user
    seeded with a password and an unverified address before this rule stays as they are, even once the entry is fixed: send
    them the link that verifies the address and sets a password, from the console or the admin API. A user
    without a password is invited, but seeding sends no email: send the invitation from the console or the admin API.
- **The whole file is checked before anything is written:** its JSON (comments are allowed; unknown and repeated members are
  refused), the variables it names, the console's rules, a verified address for every password, and the server's
  rules for the passwords of users still to be created (see "Passwords"; a tenant that the file creates starts at 15
  characters). Then each tenant is made with its API scopes, clients and users, one at a time. When an item fails for a reason
  only the database knows, such as a user id that another tenant's user holds, startup stops and names it. The items made before
  it stay, and a start after the fix creates the rest.
- **Messages and logs name items by key or id:** a slug, a scope's name, a client id. Users are named by their position in their
  tenant's list and their id, never by address.

[deploy/seed/contract-suite.json](deploy/seed/contract-suite.json) is the file CI starts the image with.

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
- ID tokens carry `sid`, the id of the user's session on the server, `auth_time`, when they signed in, and `amr`, how they
  signed in (see "Two-step sign-in").
- Signing out (`/connect/logout` or the account page) ends that session. Refresh tokens are offline access: they keep
  working until they expire, the client revokes them, the user signs out everywhere, their password or email address
  changes, or an administrator ends their sessions or disables them. Each of the last four also revokes the user's tokens.
- **Revocation** (`/t/<tenant>/connect/revoke`, RFC 7009): a client revokes only tokens issued to it. Revoking a refresh token,
  as when its user signs out, ends that sign-in's grant: its access tokens too. The user's other sign-ins, on other devices,
  keep working. Service clients revoke their own access tokens.
  An access token that an API validates on its own keeps working until it expires (see "How long sessions and tokens last").
- **Introspection** (`/t/<tenant>/connect/introspect`, RFC 7662), for an API that must see revocation at once:
  1. Create the API scope.
  2. Create an **API** client whose client id is that scope's API (its resource, or its name when it has none). It gets a secret.
  3. The API posts the tokens it receives with that client id and secret.

  It gets `active: true` and the token's claims for access tokens whose audiences include it. For anything else, a token that
  names no API among them, it gets `active: false` and nothing more.
- A client's **home URL** (optional) is where emailed links offer to send people back to, after they set their password.
- Send `ui_locales` (such as `ui_locales=ht fr`) in the authorization request to show the sign-in pages in your app's language.
  The discovery document lists the tenant's languages in `ui_locales_supported`.

## How long sessions and tokens last

Each tenant sets its own ([ADR-0029](docs/adr/0029-session-and-token-lifetimes-per-tenant.md)), on the console's **Tenant** page or with
`PATCH /tenant`. What it doesn't set follows the server's configuration.

| What | `PATCH /tenant` | Server setting | Default | From 5 minutes to |
| --- | --- | --- | --- | --- |
| A session, unused | `sessionIdleSeconds` | `SessionLifetime` | 8 hours | 30 days |
| A session, at most, from its sign-in | `sessionMaxSeconds` | `SessionMaxLifetime` | 1 day | 30 days |
| An access token, a user's or a service client's | `accessTokenSeconds` | `AccessTokenLifetime` | 1 hour | 1 day |
| A refresh token, unused: each use gives a new one | `refreshTokenIdleSeconds` | `RefreshTokenLifetime` | 14 days | 90 days |
| Refresh tokens, at most, from the user's sign-in | `refreshTokenMaxSeconds` | `RefreshTokenMaxLifetime` | 90 days | 365 days |

- **They're in whole minutes** (the API's seconds are multiples of 60) and must fit together. An unused limit is at most its maximum, an
  access token lasts at most as long as an unused refresh token, and a session's maximum is at most the refresh tokens'. Anything else
  is refused, and stops the server's start when it's in its configuration.
- **"Users sign in again at least every N"** is the two maximums. A session's covers sign-ins through AuthServer. An app with refresh
  tokens goes on after it, until theirs: it then gets `invalid_grant` and sends the user to sign in. An access token issued just before
  that ends with it.
- **A shorter limit counts at once,** for sessions already open and refresh tokens already issued: those past it are refused. A longer
  one counts for the sessions still open, and for refresh tokens from their next use. Access tokens already issued keep their expiry.
- **Refused isn't revoked.** If the limit is made longer again, a refresh token works again until its own expiry, and so does a session
  that nobody used meanwhile (one that was refused is gone). To end a user's for good, use **Sign out everywhere** on their page in the
  console, or `POST /users/{id}/sessions/end`.
- **Keep access tokens short.** An API that validates them on its own accepts one until it expires, even after the user is disabled.

## Passwords

A new password follows the same rules wherever it is set: an emailed link, the change of password page, a seed file and the
bootstrap administrator ([ADR-0024](docs/adr/0024-password-policy.md), amended by
[ADR-0025](docs/adr/0025-short-common-words-and-the-password-check.md)).

- **Length:** at least 15 characters. A tenant can choose from 8 to 64: `passwordMinLength`, on the console's **Tenant** page or
  with `PATCH /tenant`. Keep 15 unless the tenant also requires two-step sign-in: a password that stands alone needs the length.
- **Not a common one:** AuthServer has a list of about 227,000 passwords and words that many people use, and asks no outside
  service. Digits, symbols and spaces around a common word of 4 letters or more don't hide it: `Dragon123456789!` is refused. The
  words are mostly English. Inside a longer phrase, a common word is fine.
- **Not your own words:** the user's email address or names, or the tenant's name or slug, alone or with digits and symbols around.
  One made only of digits is refused only alone or with symbols around: a longer number may hold it by chance.
- **Nothing else:** no capital letters or digits to add, no expiry, no history. A few unrelated words make a good password.
- **Not text:** broken Unicode is refused, and so are more than 30 accents or other marks on one letter.
- **Existing passwords keep working,** whatever their length. The rules apply the next time one is set.

After 100 wrong passwords in a row, at sign-in or where a page asks for the password again, a password is **blocked**: the right one
is refused too, while open sessions keep working. The right password, before that, starts the count again. The user sets a new
password with "Forgot your password?", or with a link that an administrator sends from the console's user page, which shows the
block. Anyone who knows an address can block its password this way, but it takes them about an hour and a half.

If emails can't be sent and nobody can sign in to the console, unblock a password in the database, as a superuser (the server's own
role sees one tenant at a time):

```sql
UPDATE auth.users SET failed_passwords = 0 WHERE id = '<user id>';
```

The list comes from two public ones, with their licenses beside it
([README](src/AuthServer.Core/Users/CommonPasswords/README.md)). `dotnet run tools/build-common-passwords.cs` builds it again.

## Two-step sign-in

Users can add an authenticator app to their account. A second factor can be required of all of a tenant's users
([ADR-0021](docs/adr/0021-authenticator-apps-recovery-codes-and-a-tenant-requirement.md)), or of one user
([ADR-0028](docs/adr/0028-requiring-a-second-factor-for-one-user.md)).

- **Setting up:** on the account page, **Two-step sign-in**. Any authenticator app that scans a QR code works (TOTP: 6 digits,
  every 30 seconds). The page also shows the key as text. Setting up asks for the password and a code from the app. The user then
  gets ten recovery codes, shown once, and their other sessions end.
- **Signing in:** after the right password, a code from the app, a recovery code, or a [passkey](#passkeys). No session opens
  before it. The step between lasts 5 minutes, and no browser is remembered: every sign-in asks.
- **Codes:** a code from the app works once. Wrong codes count toward lockout, as wrong passwords do (5 attempts, then 5
  minutes), and those sent at once each count, for both. After 100 wrong codes from the app in a row, only a recovery code works, until a recovery code is used or an
  administrator removes the authenticator. Each recovery code works once; case, spaces and the hyphen don't matter. Getting new
  ones replaces them all.
- **Asked again:** once a user has an authenticator, changing their password or email address, getting new recovery codes,
  replacing or removing the authenticator, and an administrator's actions on another administrator in the console ask for a
  code with the password.
- **A tenant's requirement:** `mfa`, `optional` (the default) or `required`, on the console's **Tenant** page or with
  `PATCH /tenant`. While it's `required`, users with neither an authenticator nor a passkey set up an authenticator at their next
  sign-in, sessions opened with a password alone end at their next request, the refresh tokens of those sign-ins get
  `invalid_grant`, and `prompt=none` gets `login_required`. Users can replace their authenticator, not remove it. Back to
  `optional` ends nothing.
- **A requirement for one user:** `mfaRequired`, false by default, does the same for that user alone, whatever the tenant's `mfa`.
  False doesn't exempt them from the tenant's. A product's back end sets it with `POST /users` or `PATCH /users/{id}`, such as for the
  people its own roles make sensitive: AuthServer can't see those roles, so set it to false when someone loses the role. In the
  console, it's on the user's page and when inviting someone. For another administrator the page asks for one's own password, and
  nobody changes their own. Turning it on leaves the sessions that had a second factor.
  - The password is what lets a user set up their first authenticator. If someone else may know it, also send the user a
    `set_password` link.
  - The user isn't told by email: they're asked to sign in again at their next request.
- **A lost phone and lost recovery codes:** an administrator removes the authenticator, on the console's user page or with
  `POST /users/{id}/mfa/reset`. That removes the user's passkeys too, ends their sessions and revokes their tokens. They then sign
  in with their password, and set up a new authenticator if a second factor is required of them: a reset doesn't change that.
- **What apps see:** the ID token's `amr`, always a JSON array. Refreshed ID tokens keep the sign-in's. Access tokens and userinfo
  don't carry it. `acr` and `acr_values` aren't supported.

  | Sign-in | `amr` |
  | --- | --- |
  | A password alone | `["pwd"]` |
  | A password, then a code from the app | `["pwd", "otp", "mfa"]` |
  | A password, then a recovery code | `["pwd", "mfa"]` |
  | A passkey | `["pop", "mfa"]` |
  | A password, then a passkey | `["pwd", "pop", "mfa"]` |
  | The tenant's own provider | `["fed"]` |
  | The tenant's own provider, then a code from the app, a recovery code or a passkey | `["fed", "otp", "mfa"]`, `["fed", "mfa"]` or `["fed", "pop", "mfa"]` |
  | The tenant's own provider, trusted for its second factor and stating one | `["fed", "mfa"]` |

- **At rest:** the key is encrypted with ASP.NET Core Data Protection, for its user and tenant. Recovery codes are hashed, like
  passwords. Losing the Data Protection key ring loses every authenticator: recovery codes still work, and administrators can
  remove authenticators.

The QR code is drawn on the server with [Net.Codecrete.QrCodeGenerator](https://github.com/manuelbl/QrCodeGenerator) (MIT).

## Passkeys

Users can sign in with a passkey instead of a password ([ADR-0026](docs/adr/0026-passkeys.md)). A phone, a computer, a password
manager or a security key keeps it, and the person unlocks it with a fingerprint, a face or a PIN. A fake sign-in page can't use it:
a browser only offers a passkey on the domain it was made for.

- **Adding one:** on the account page, **Passkeys**. It asks for the password, and for a code when the user has an authenticator,
  then for a name. An email tells the user. A user can have 20. The page lists them, with when each was added and last used, and
  removes them. Removing one asks for the password again and ends the user's other sessions. Where a second factor is required, by
  the tenant or of this user, a user without an authenticator can't remove their only passkey: they add another one, or set up an
  authenticator, first
  ([ADR-0027](docs/adr/0027-keeping-a-required-second-factor.md)).
- **Signing in:** the sign-in page's **Sign in with a passkey**, or the browser's suggestion in the email field. It's a complete
  sign-in, with two factors: no code follows, also where a second factor is required.
- **After a password:** where a code is asked, a passkey works instead. Where a second factor is required, a user with a
  passkey and no authenticator is asked for the passkey. Where it isn't, the password alone still works for them.
- **The password stays:** a passkey doesn't replace it, and a new password keeps the passkeys. The page shown after an emailed link sets a
  password says so when the user has any, since someone else could have added one.
- **Lockout:** a refused passkey never counts toward it, and a passkey still works while the account is locked out or its password
  is blocked. Refusals do count toward `RateLimits:FailedSignInsPerIp`. Disabling a user stops their passkeys too.
- **Losing them:** the password still works. Where a second factor is required, a user without an authenticator then needs
  an administrator's reset (see "Two-step sign-in").
- **Browsers:** Chrome or Edge 129, Firefox 119, Safari 18.4, or later. In an older one, or without JavaScript, the sign-in page
  hides the button and works as before. The pages' one script is a static file, `js/passkeys.js`, which a
  `script-src 'self'` policy allows.

**The domain is a lasting choice.** Passkeys belong to the host of `AuthServer:PublicOrigin`, and changing that host loses every
passkey. For a server that may move to another host, set `AuthServer:Passkeys:Domain` to a parent domain before users add any:
`example.com` lets a server move from `id.example.com` to `login.example.com`. All tenants share the domain, so a browser may offer
a passkey from another tenant, which the server refuses; each passkey's label names its tenant. A server reached through an IP
address has no passkeys.

After a change of domain, the old passkeys no longer work, but still count as a second factor. Once users have added new ones, they
should remove the old ones on their account page. An administrator's reset helps those who can't sign in any more.

## Sign-in with a tenant's own provider

A tenant's users can sign in with the account they have at work ([ADR-0030](docs/adr/0030-upstream-openid-connect-per-tenant.md)):
Microsoft Entra ID, Google Workspace, any provider that speaks OpenID Connect with the code flow, signed ID tokens and a discovery
document, one that speaks SAML 2.0 ([ADR-0034](docs/adr/0034-sign-in-through-a-saml-identity-provider.md)), or an Active Directory or
another LDAP directory ([ADR-0035](docs/adr/0035-sign-in-with-a-directory-account.md)). A tenant has up to 20 connections to such
providers. Its administrator makes them on the console's **Sign-in providers** page, which asks for their password, or a back end through
the admin API (`/connections`).

**A connection trusts its provider.** Whoever runs the provider can sign in as any of the tenant's users whose address is in the
connection's domains, administrators apart. List only domains that belong to them.

### Set one up

For a SAML provider or a directory, see the next sections.

1. At the provider, register a web application with a client secret:
   - **Entra ID:** an app registration for accounts in this directory only. In **Token configuration**, add these optional claims to the ID
     token: `email`, without which nobody can be matched to an account; `xms_edov`, whether the address's domain is verified; `given_name` and
     `family_name`, for the names of new users; and `amr`, if you want Entra's second factor to count here. Users need an email address in the
     directory: their user name never counts as one.
   - **Google Workspace:** an OAuth client of type "Web application", in a project of the Workspace, for internal users.
   - **Another provider:** a confidential client with the authorization code flow, allowed the scopes `openid`, `profile` and `email`. It must
     send `email_verified`, in the ID token or from its user info endpoint; without it, only users who are already linked can sign in. A
     provider that takes only pushed authorization requests isn't supported.
2. In the console, **Sign-in providers**, **New provider**: the provider's kind, the directory's id (Entra) or the issuer (another provider), the client id
   and secret, a name for the button, and the email domains. The kind, the directory and the issuer can't change later.
3. Give the provider the redirect URI that the next page shows: `https://<server>/t/<tenant>/connect/upstream/<id>/callback`.
4. Tick **Enabled**. The console leaves a new connection off until you do. Note when the client secret expires: sign-in through the
   provider stops that day.

### Set up a SAML 2.0 provider

For Entra ID and Google Workspace, prefer their own kinds above: they keep a user's own id, whatever their address becomes, and Entra
says whether an address is verified.

**SAML can't say whether an address was verified, so the provider's word is enough.** Only connect a provider where people can't change
their own address: someone could take a colleague's account at their first sign-in, administrators apart.

1. At the provider, start a SAML application, and get the provider's metadata document (an XML file).
2. In the console, **Sign-in providers**, **New provider**, **SAML 2.0**: a name for the button, the email domains, and the metadata
   document, which gives the provider's issuer, its sign-in address and its certificates. You can also type these three. Choose what
   says who a user is (the table below): the NameID, or an attribute whose name you type in **Subject attribute**. The kind, the
   issuer and the subject attribute can't change later.
3. Give the provider the two addresses that the next page shows:

   | Address | What providers call it |
   | --- | --- |
   | `https://<server>/t/<tenant>/connect/upstream/<id>/metadata` | Entity id, identifier, audience, client id. AuthServer's own metadata document is there too |
   | `https://<server>/t/<tenant>/connect/upstream/<id>/acs` | ACS URL, reply URL, assertion consumer service |

4. Tick **Enabled**.

| Provider | What to set there | Who the user is |
| --- | --- | --- |
| Entra ID (an enterprise application) | Leave the signature at SHA-256, and token encryption off. The claims it sends by default have the address and the names | Subject attribute `http://schemas.microsoft.com/identity/claims/objectidentifier`: the directory's own id. The NameID is the user name by default, which can go to someone else |
| Google Workspace (a custom SAML app) | Map the primary email to `email`, the first name to `firstName` and the last name to `lastName` | The NameID is the main address by default, which can go to someone else: better an attribute that you map to an id that never does, such as an employee id |
| Keycloak (a SAML client, which can be imported from AuthServer's metadata document) | Turn **Client signature required** off: importing turns it on. Add a mapper for the user's email, with the SAML attribute name `email`. Leave the encryption of assertions off | The NameID, with the client's NameID format set to `persistent`. The user name is sent by default |

What AuthServer reads, whatever the provider: the first of these attributes that is present, and none that has several values.

| | Attribute names |
| --- | --- |
| Address | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`, `email`, `mail`, `urn:oid:0.9.2342.19200300.100.1.3`; else the NameID, when its format is an email address |
| First name | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname`, `givenName`, `firstName`, `urn:oid:2.5.4.42` |
| Last name | `http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname`, `surname`, `lastName`, `sn`, `urn:oid:2.5.4.4` |
| Second factor, for `trustsSecondFactor` | `http://schemas.microsoft.com/claims/authnmethodsreferences` with the value `http://schemas.microsoft.com/claims/multipleauthn`, or the authentication context `https://refeds.org/profile/mfa` |

- **The provider must sign its answers** (the assertion, the response or both) with RSA and SHA-256 or better, name itself in the response,
  and post them. A NameID whose format is `transient`, new at each sign-in, is refused: name a subject attribute instead.
- **Not supported:** encrypted assertions, a provider that requires signed requests, and sign-in that starts at the provider. A tile on the
  provider's portal must lead to your app's address, not to AuthServer's. The server's log says why an answer was refused
  (`EncryptedAssertion`, or `NotAsked` for one that started at the provider), with the connection's id. A request that the provider
  wanted signed is refused there, on its own page.
- **Replace the certificate in time.** Providers change theirs, every three years for Entra ID by default. Add the new one on the connection's
  page before the provider uses it, or its users can't sign in; administrators still can, with their password. Up to five work side by
  side. A new metadata document replaces them all. The console warns 30 days before the last one ends. That date is only a
  reminder: AuthServer goes on taking a certificate after it.
- **Nothing is called.** AuthServer never contacts a SAML provider, so one on your own network works without any setting.

### Set up Active Directory or another LDAP directory

**Prefer Entra ID, AD FS or another provider when there is one.** With those, AuthServer never sees a work password. With LDAP, people type
it on AuthServer's own page, which gives it to the directory. It's never stored or logged.

**LDAP can't say whether an address was verified, so the directory's word is enough.** Only connect a directory where people can't change
their own `mail`: someone could take a colleague's account at their first sign-in, administrators apart.

1. **The server's operator allows the directory** for that tenant, in the server's settings, and restarts it. AuthServer calls no other. The console
   doesn't offer this kind to a tenant that has none:

   ```json
   "AuthServer": { "Connections": { "Directories": [ { "Tenant": "contoso", "Host": "dc1.contoso.com", "Port": 636 } ] } }
   ```

   As environment variables: `AuthServer__Connections__Directories__0__Tenant`, `…__Host` and `…__Port`. The port is 636 when it's left out. The
   address may be a private one, and `AllowPrivateNetworks` doesn't matter here. Whoever runs the name's DNS decides which machine is
   called: on a server shared by several customers, prefer an IP address that the directory's certificate has, or a name in DNS that you control.
2. **In the directory, create an account that only reads** people under one place: their `mail`, `givenName` and `sn`, and their id, `objectGUID`
   (Active Directory) or `entryUUID` (others). In Active Directory, any ordinary user can, unless someone changed that.
3. **In the console,** **Sign-in providers**, **New provider**, **LDAP or Active Directory**: a name for the button, the email domains, and what
   follows. The kind, the base and the directory's type can't change later.

   | Setting | What to type |
   | --- | --- |
   | Server | One that the operator allowed. It must speak LDAP over TLS (`ldaps`); there is no `StartTLS`, and nothing is sent without encryption |
   | Directory | Active Directory, or another |
   | Service account | Its full name, such as `cn=authserver,ou=services,dc=contoso,dc=com`. Active Directory also takes `authserver@contoso.com` |
   | Base | Where people are, such as `ou=staff,dc=contoso,dc=com` |
   | Wrong passwords | How many go to the directory for one person before AuthServer stops for 30 minutes: 5, or from 1 to 20 |
   | Certificates | The root authority that the server's certificate comes from, when it's your own (Active Directory's usually is). Only it then counts. Empty: those that AuthServer's system trusts |

4. Press **Test** on the next page: it says whether the network, the certificate, the service account or the base fails. Then tick **Enabled**.

- **Guesses made here count in the directory,** which locks people out of Windows at its own number. Keep **Wrong passwords** below that number,
  and the time after which the directory forgets wrong ones at 30 minutes or less. The count is kept in the database, for all instances together. A
  password that got no answer within 10 seconds counts too, since the directory has it: after a few of those, someone may have to wait 30 minutes
  though the directory works again.
- **The service account has the same number.** When its password changes in the directory, change it here too. Until then nobody can sign in through
  the connection, and once the directory has refused it that often, AuthServer stops calling for 30 minutes, so that nobody can keep the account
  locked by trying to sign in. **Test** says so. Typing the new password here starts again at once. After a first refusal, and until a password
  is accepted, one without an answer counts as refused. Before that it doesn't, or a directory that hangs would stop everyone for 30 minutes:
  if it's that slow **and** the password is wrong, the number doesn't hold.
- **Another server or other certificates** need the service account's password typed again, here or as `accountPassword` in the admin API: it's sent
  there.
- **Each connection counts for itself.** When two of them, in one tenant or two, lead to the same directory, their numbers add up there: divide it
  between them.
- **Anyone who knows an address can stop its sign-in here** for 30 minutes, with that many wrong passwords. Windows isn't affected.
- **People are found by their address** in `mail`, and in Active Directory by their user name too when it looks like one (`userPrincipalName`). That
  finds them, but never counts as their address: someone without a `mail` can only sign in once linked. An address that two people have finds nobody.
- **An expired password** is refused like a wrong one: people change it in Windows. The audit event says why (`password_expired`,
  `disabled`, `locked_out`, `wrong_password`, `not_found`, `too_many_wrong` or `unreachable`); the page doesn't. `unreachable` leaves one event for
  each connection and IP address every 15 minutes, not one for each attempt.
- **A password of more than 1,024 bytes** is refused without asking the directory.
- **LDAP knows no second factor,** so `trustsSecondFactor` is refused: AuthServer asks for its own when the user or the tenant requires one.
- **Not supported:** groups, several servers for one connection, and following a directory's references to other servers.

### What users see

- **The sign-in page asks for the address first,** and shows a button for each provider, "Continue with Contoso". An address in a
  connection's domains goes to its provider, and any other goes on to the password. That depends on the domain alone, never on whether the
  address has an account. In a tenant without a connection, the page stays as it was.
- **For a directory, the page asks for the password itself:** "Your Contoso password". That one goes to the directory alone, and one typed
  under "Use a password" stays here: AuthServer never tries a password in both places.
- **"Use a password" always stays,** for administrators, and for when a provider is down.
- **When an app asks for a fresh sign-in** (`prompt=login`, `max_age`), so is the provider. Whether it really asks again is up to the provider. A directory's
  password is always typed again.
- **The account page** lists the providers a user is linked to.

### Who gets in

1. **Someone already linked:** by the provider's own id for them, whatever their address has become there.
2. **Else a user with their address,** who is then linked. The address must be in one of the connection's domains (exactly: `contoso.com`
   isn't `mail.contoso.com`), and the provider must vouch for it: `email_verified` for Google, with the Workspace's domain (`hd`), and for
   another OpenID Connect provider; Entra's word is enough, unless `xms_edov` is false, and so is a SAML provider's or a directory's. An invited user becomes active, and their invitation stops working.
   A user who could sign in already gets an email about it. If nobody had confirmed the account's address, its password, passkeys, authenticator
   app, links to other providers and sessions go: whoever set them never proved the address was theirs.
3. **Else a new user,** if the connection has `createUsers`. Without it, the page tells them to ask their administrator.

- **Administrators are never linked by their address.** They add their account themselves, on their account page, with their password: a
  connection made by mistake, or by someone with a stolen client secret, can't open the console.
- **A disabled user is refused.** A lockout or a blocked password isn't looked at: both protect the password.
- **A link can be removed,** by an administrator on the console's user page, or by an administrator for their own account. That ends the
  user's sessions and their apps' refresh tokens. Someone still at the provider is linked again at their next sign-in: disable the user to keep them out.
- **Names and addresses aren't updated** from the provider at later sign-ins.
- **Someone who leaves the organization** keeps the sessions and refresh tokens they have until those end (see "How long sessions and tokens
  last"): have the directory disable them here too (see "Provisioning users from a directory (SCIM)"), or do it yourself. LDAP can't do it for
  you: AuthServer asks an LDAP directory about someone only when they sign in.
- **A user without a password** can't use the account pages that ask for it: a new address, a passkey, an authenticator app.
  "Forgot your password?" gives them one, unless `required` is on.

### The rules of a connection

| Rule | When it's on |
| --- | --- |
| `createUsers` | Someone without an account gets one at their first sign-in. Off by default |
| `required` | The provider is the only way in for users of its domains: passwords, passkeys and links to the tenant's other providers are refused, and "Forgot your password?" sends nothing, with the answers those pages always give. It counts from the next sign-in. They can't change their own address either, which would take them out of its domains: an administrator does ([ADR-0031](docs/adr/0031-an-address-whose-provider-is-required.md)). Never for administrators, so a provider that is down doesn't lock the tenant out. Off by default |
| `trustsSecondFactor` | Someone whose ID token's `amr` has `mfa`, or whose SAML answer says the same (above), isn't asked for a second factor here. If the provider says nothing, they still are. Refused for a directory. Off by default: AuthServer asks as after a password, when the user has a second factor or needs one |
| `enabled` | The provider signs users in. Off: no button, and its answers are refused. Sessions already open go on |

Deleting a connection deletes its links and keeps the users; one without a password sets one with "Forgot your password?".

### Calls to providers

The server never calls a SAML provider, and it calls only the directories that its operator allows (above). It calls the others for their
discovery document, their keys and their tokens, and for another provider's user info: `https` only, without redirects or a proxy, for at
most 10 seconds and 1 MB. **It never calls a private or local address,** checked when it connects: a tenant's administrator chooses the
provider's address, and could otherwise reach your internal network. For a provider on your own network, set
`AuthServer:Connections:AllowPrivateNetworks` to `true`, if you trust every tenant's administrators with that. The provider's tokens aren't
kept, and its client secret is encrypted with Data Protection and never shown again.

## Provisioning users from a directory (SCIM)

A tenant's directory can create, change and disable its users here with SCIM 2.0
([ADR-0032](docs/adr/0032-provisioning-users-with-scim.md)), at `https://<server>/t/<tenant>/scim/v2`. Someone who leaves the organization is
then out without anyone here thinking of it: their sessions and refresh tokens end as soon as the directory says so, about every 40
minutes for Entra ID. Access tokens already issued work until they expire.

It goes well with sign-in through the same directory (above): leave `createUsers` off on the connection, and only the people that the
directory sends get in.

### Set it up with Entra ID

1. In the console's **Clients**, create a client of type **Service** with the scope `admin.scim.manage` alone. The next page shows its
   secret, once, and the two addresses to copy. Give each directory a client of its own.
2. In the Entra admin center, **Enterprise apps**, **New application**, **Create your own application**, then "Integrate any other
   application you don't find in the gallery". In its **Provisioning**, make a configuration with OAuth 2.0 client credentials:

   | Entra's field | Value |
   | --- | --- |
   | Tenant URL | The SCIM address: `https://<server>/t/<tenant>/scim/v2` |
   | Token endpoint | `https://<server>/t/<tenant>/connect/token` |
   | Client ID, Client Secret | The client's |
   | How credentials are sent, if it asks | Header or Body, not Both: OAuth 2.0 allows one at a time |
   | OAuth 2.0 scopes, if it asks | `admin.scim.manage`. Without a scope, the client gets that one |

3. **Test Connection**, then in the attribute mappings:
   - turn off the mapping of groups, which AuthServer doesn't take;
   - if people's user principal names differ from their email addresses, and some of them already have an account here, match on
     `emails[type eq "work"].value` as well as on `userName`. Otherwise Entra doesn't find them, and creating them answers 409.
4. Assign the people to provision, try one with **Provision on demand**, then start the provisioning.

Another directory works the same way if it signs in with OAuth 2.0 client credentials. Okta doesn't yet: it needs a long-lived token, which
AuthServer doesn't have.

### What the directory changes

| The directory sends | AuthServer |
| --- | --- |
| A new user | Creates them without a password, and sends no email. Their address is unproven until they sign in through the tenant's provider, or use an invitation that you send |
| `userName` | Keeps it as sent, unique in the tenant. It isn't used to sign in. For a user whom no directory manages, it's their email address |
| `emails` | Keeps one: the primary address, else the work one, else the first. Without any, `userName` if it's an address. A new one ends the user's sessions, and a proven old one is told |
| `name`, `preferredLanguage` | Keeps the first and last names, and the language |
| `externalId` | Keeps it, and shows it only to the client that sent it |
| `active: false` | Disables the user: sessions and refresh tokens end, and links stop working |
| `active: true` | Enables the user, if the directory disabled them. Someone whom an administrator or a back end disabled stays disabled |
| `DELETE` | Erases the user, for good. Entra sends it 30 days after someone's deletion there |
| Groups, a password, a job title and the rest | Ignores them, and keeps nothing |

- **Administrators are left alone.** The directory reads them, and any change answers 403. **When an administrator leaves, disable them in the
  console yourself.** Entra's provisioning log shows the refused change.
- **A user belongs to the client that creates or first changes them.** Another client's change answers 403. Deleting the client keeps its
  users, and the next directory to change one takes them over.
- **An address from the directory gets no link that its user asks for** until it's proven
  ([ADR-0033](docs/adr/0033-links-to-an-address-that-a-directory-set.md)): "Forgot your password?" sends nothing, and signing in tells them to ask
  their administrator. Otherwise, whoever got hold of the client's secret could move a user's address to one of theirs, and take the account
  over. The tenant's provider proves the address at the next sign-in. **In a tenant without one, send a link yourself,** from the
  console's user page or with `POST /users/{id}/action-email`, to each user that the directory creates and after each address that it changes.
  Check the address first, and don't have a back end invite every new user by itself: it would let in anyone that the secret's holder creates.
- **Keep the client's secret as you would an administrator's password.** Whoever has it can create, disable, rename and erase the tenant's users,
  administrators apart. If they also have an account at one of the tenant's sign-in providers, they can give a user their own address there,
  sign in, and take that user's account over, unless the user is already linked to that same provider. A proven old address gets an
  email about the change. Replace the secret in the console if it may have leaked.
- **The console's user page** names the client that manages the user, and says whether it disabled them. **Keep disabled** makes that an
  administrator's decision, which the directory can't undo. What you change on such a user may be overwritten at the directory's next change.
- **An address with a character that user names don't allow,** such as an apostrophe, is refused (400), as it is everywhere here.
- **A `userName` or an address that another user has** answers 409. That includes an account made here whose address is the `userName` of a
  user of the directory: until one of the two changes, the directory can't change, disable or delete that account.
- **A mistake in the directory reaches here.** Unassigning everyone disables everyone, and assigning them again undoes that. A deletion can't
  be undone: turn on Entra's prevention of accidental deletions.

### What the endpoint speaks

`GET`, `POST`, `PUT`, `PATCH` and `DELETE` on `/Users`, and `/ServiceProviderConfig`, `/ResourceTypes` and `/Schemas`. Filters take `eq`, joined by
`and`, on `id`, `userName`, `externalId` and the email address; any other answers 400 `invalidFilter`. Pages hold 200 users at most
(`startIndex`, `count`). A request's body has 256 KB at most (413). There are no groups, bulk requests, sorting or ETags. Errors are SCIM's
own. The client's requests count in its budget (1,200 a minute by default), and the scope opens nothing in the admin API.

**The directory puts people's user names in its URLs** (`?filter=userName eq "…"`), as the standard has it. AuthServer never logs them. Leave
the query string out of your proxy's logs and your tracing, and keep `Microsoft.AspNetCore` logging at `Warning`.

## Languages, branding and email templates

AuthServer's user pages and emails speak English (`en`), French (`fr`) and Haitian Creole (`ht`)
([ADR-0016](docs/adr/0016-localization-branding-and-email-templates.md)). The French and Creole texts are drafts until a
native speaker reviews them. The console stays in English.

- **Languages:** a tenant enables one or more of the three and names a default. A new tenant has English alone. Its
  administrators change that on the console's **Tenant** page, or with `PATCH /tenant`.
- **A page's language** is the first of these that the tenant enables: the language picked on a page, the `ui_locales` of
  the app's authorization request, the signed-in user's `language`, the browser's `Accept-Language`, and the tenant's
  default. A tag matches a language whole, or by its first part: `fr-CA` gives French.
- **The picker:** when a tenant enables more than one language, every user page offers them. The choice is kept in a cookie
  (`AuthServer.Language`, under the tenant's path, for a year), and saved as a signed-in user's language.
- **An email's language** is its recipient's `language` when the tenant enables it, else the tenant's default: never the
  language of the page, nor of whoever sent it. Set users' languages through the admin API (`language`) or the console.
- **The look:** an accent color (`#RRGGBB`), a logo (PNG, JPEG or WebP, at most 200 KB; SVG is refused, since it can carry
  scripts) and the name emails come from (at most 64 characters, without control or invisible formatting characters, such
  as line breaks or direction marks). Buttons have exactly that color. Links take it too, or the nearest shade that reads on the page
  when it's too pale (or too dark, on a dark theme). The rest of the look is the tenant's theme, which operators pick: see "Themes".
  The logo is served to anyone at `/t/<tenant>/Auth/Branding/Logo` and shown on pages
  and in emails, where mail clients may hold it back until the reader allows images; the tenant's name shows meanwhile.
  Emails come from the tenant's sender name, at the server's `Smtp:FromAddress`.
- **Email templates:** a tenant may replace the subject and body of any email, in any of its languages, with its own plain
  text. AuthServer turns it into the email's HTML, in the tenant's look: blank lines make paragraphs, and `{{link}}` becomes a
  button followed by the address. Nothing a tenant writes is markup: every character is encoded. A template in a language
  the tenant doesn't enable is kept, unused.

  | Message | Email | Placeholders |
  | --- | --- | --- |
  | `invitation` | An administrator's invitation | `{{tenant}}`, `{{link}}`, `{{expires}}` |
  | `registration` | The link a sign-up sends, which confirms the address and sets the password | the same |
  | `email_verification` | A link that confirms the address only: the sign-in page's, and administrators' | the same |
  | `account_setup_requested` | "Forgot your password?", for an unverified or invited account | the same |
  | `password_reset_requested` | "Forgot your password?", for a verified account | the same |
  | `email_change` | The link sent to a new address | the same |
  | `password_reset` | An administrator's link to set a new password | `{{tenant}}`, `{{first_name}}`, `{{last_name}}`, `{{link}}`, `{{expires}}` |
  | `email_changed` | The notice to an old address | `{{tenant}}`, `{{changed_at}}` |
  | `passkey_added` | The notice that a passkey was added to the account | the same |

  A user's names go only into `password_reset`, the link an administrator sends, and only to an address the user has confirmed
  ([ADR-0017](docs/adr/0017-names-only-to-proven-addresses.md),
  [ADR-0018](docs/adr/0018-names-only-in-administrators-password-links.md)).
  Whoever chose the names may not own the address: someone who signs up with another person's address, or a product's user who
  invites a stranger. Anyone can ask for "Forgot your password?", and the two notices warn against whoever made the change, so
  none of them greets by name. A template saved before these rules that holds names where they're no longer offered
  sends them empty, and the console's editor lists its problems. The names `password_reset` carries may still not be the
  owner's: names an administrator or a back end set, or names chosen by whoever registered the address before its owner
  confirmed it. A tenant with open sign-up may prefer not to use names. A product shouldn't let one of its users set another
  user's names. Nor should it send `set_password` itself for a "forgot password" request it can't tie to the account's owner:
  send users to AuthServer's "Forgot your password?" page instead.

  A body holds `{{link}}` exactly once (none in `email_changed` and `passkey_added`). A subject is one line without `{{link}}`,
  of at most 200 characters; a body has at most 5,000. Neither holds a NUL character. Any other `{{…}}` is refused. Values are put in once: a name that contains
  `{{link}}` stays text. `{{expires}}` is a duration in words, and `{{changed_at}}` a time such as `2026-01-15 09:30 UTC`.

## Themes

A theme is a named look that operators define, such as one for each product that the server signs users in to
([ADR-0037](docs/adr/0037-themes.md)). Each tenant has one theme or none, on its pages, the console included, and in its emails. The
tenant's own logo and accent color stay on top. Themes are settings of the server:

```json
{
  "AuthServer": {
    "Themes": [
      {
        "Name": "harbor",
        "Fonts": ["Trebuchet MS", "sans-serif"],
        "CornerRadius": 2,
        "Colors": { "Accent": "#0b6e4f", "Background": "#eef4f1", "Border": "#c9d8d1" },
        "DarkColors": { "Background": "#101614", "Surface": "#18211e", "Text": "#e4ece8", "Muted": "#a2b0aa", "Border": "#34413c" }
      }
    ]
  }
}
```

| Setting | Values | When it's left out |
| --- | --- | --- |
| `Name` | 2 to 63 characters: lowercase letters, digits, and hyphens inside. Unique | Required |
| `Colors` | `Accent` (buttons and links), `Background`, `Surface` (cards, fields, the top bar), `Text`, `Muted` (hints) and `Border`, each `#RRGGBB` | AuthServer's own, one by one |
| `DarkColors` | The same, for people whose system asks for dark. All but `Accent`, which is then the one of `Colors` | No dark variant |
| `Fonts` | Up to 5, in order: fonts of the person's device (letters `a` to `z`, digits, spaces and hyphens), or `serif`, `sans-serif`, `monospace`, `system-ui` | AuthServer's own list |
| `CornerRadius` | Corners of cards, in pixels, from 0 to 16. Fields and buttons have two less | 8 |

- **Pick one for a tenant** on the operators' **Tenants** pages, with `theme` in the admin API (`POST /tenants`, `PATCH /tenants/{id}`), or
  with `theme` in the seed file. A tenant's own administrators can't change it.
- **A tenant without a theme** has the one named `default`, if you define one, else AuthServer's own look. If the server is for one
  product, define `default` and pick nothing. The error page outside a tenant has that look too.
- **Startup checks every theme,** and stops with the theme, the value and the reason. A setting it doesn't know is refused as well. Text
  needs a contrast of at least 4.5:1 with what is behind it (WCAG's level AA): `Text` and `Muted` on `Surface` and `Background`, `Text` on
  success messages, and error messages on `Surface` and `Background`.
- **Errors and success messages keep AuthServer's colors,** so that a warning looks like one everywhere. A theme holds no CSS, HTML, image,
  script or font file. An app that needs more embeds AuthServer and brings its own layout: see "Your own layout".
- **On a dark surface the logo gets a white plate,** since most logos are made for white.
- **Emails** have `Colors`, never `DarkColors`: many mail clients can't switch, and others darken emails on their own.
- **A change needs a restart,** of every instance. If you take a theme out while tenants have it, they get the look of a tenant without a
  theme: nobody's sign-in stops. The tenant's page in the console says so, and the log has a warning with the tenant's id.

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
   | `admin.tenant.manage` | The tenant's own languages, branding and email templates |
   | `admin.connections.manage` | The tenant's connections to its own sign-in providers. A client that has it can let a provider sign in as any of the tenant's users, administrators apart |
   | `admin.scim.manage` | The tenant's users with SCIM, for a directory, and nothing in this API. See "Provisioning users from a directory (SCIM)" |
   | `admin.tenants.manage` | Tenants. Only in the `system` tenant, for the operators' automation |

2. Get a token with the client credentials grant:

   ```bash
   curl -s https://localhost:7028/t/<tenant>/connect/token \
     -d grant_type=client_credentials -d client_id=<id> -d client_secret=<secret> -d scope=admin.users.manage
   ```

3. Call the API with `Authorization: Bearer <access_token>`:

| Method and path | Does | Scope |
| --- | --- | --- |
| `POST /users` | Creates a user without a password: `email`, `firstName`, `lastName`, `language` (`fr`, `en-US`…), `mfaRequired` (default `false`), optional `id`. Answers 201 | manage |
| `GET /users/{id}` | Reads a user | read |
| `POST /users/lookup` | Finds a user by exact email, sent in the body (`{"email": "..."}`) so it stays out of URLs. Answers `{"items": [...]}` | read |
| `POST /users/search` | Lists users, oldest first. Optional, in the body: `query` (up to 100 characters, matched anywhere in the email address or names, ignoring case), `status`, `limit` (1 to 200, default 50) and `cursor` (the previous answer's `next`). Answers `{"items": [...], "next": ...}` | read |
| `PATCH /users/{id}` | Changes `firstName`, `lastName`, `language`, `email` or `mfaRequired` (JSON merge patch: `null` clears a name or the language, and nothing else). Answers the user | manage |
| `DELETE /users/{id}` | Erases the user. Answers 204 | manage |
| `POST /users/{id}/disable`, `/enable` | Disabling refuses sign-in, ends sessions, revokes tokens and voids links. Enabling restores sign-in only | manage |
| `POST /users/{id}/mfa/reset` | Removes the user's authenticator app, recovery codes and passkeys, which ends their sessions and revokes their tokens. `mfaRequired` stays as it was. 204, also when they had none | manage |
| `GET /users/{id}/sessions`, `POST /users/{id}/sessions/end` | Lists the user's sessions; ends them all and revokes the user's tokens | read, manage |
| `GET /audit-events` | The tenant's audit events, newest first. Optional: `userId`, `action` (an event code), `since` (ISO 8601), `limit` (1 to 200, default 50) and `cursor` (the previous answer's `next`). Answers `{"items": [...], "next": ...}` | `admin.audit.read` |
| `POST /users/{id}/action-email` | Emails a link. `actions`: `["verify_email", "set_password"]` (an invitation), `["set_password"]` or `["verify_email"]`. `["set_password"]` sends `password_reset`, the one email that may greet by name, without the wait between links users ask for: never send it for an anonymous "forgot password" request, which belongs on AuthServer's own page. Optional: `clientId` and one of its `redirectUri`s (else its home URL) to return to afterwards, and `lifetimeSeconds` (up to 30 days). 204, or 503 `email.not_sent` if the email can't be sent: calling again sends a new link | manage |
| `GET /clients`, `GET /clients/{id}` | Lists the tenant's clients, reads one. `{id}` is the `id` in answers, not the client id | `admin.clients.manage` |
| `POST /clients` | Creates a client: `clientId`, `displayName`, `type` (`public`, `confidential`, `service`, `api`), `redirectUris`, `postLogoutRedirectUris`, `homeUri`, `scopes`. Answers 201, with `clientSecret` shown this once | `admin.clients.manage` |
| `PATCH /clients/{id}` | Changes `displayName`, `redirectUris`, `postLogoutRedirectUris`, `homeUri` or `scopes` (merge patch; lists are replaced whole) | `admin.clients.manage` |
| `DELETE /clients/{id}` | Deletes the client, its grants and its tokens. Answers 204 | `admin.clients.manage` |
| `POST /clients/{id}/secret` | Replaces the secret at once and revokes the client's own tokens: introspection and the admin API refuse them, while an API that validates JWTs on its own accepts them until they expire. Answers the client with its new `clientSecret` | `admin.clients.manage` |
| `GET /scopes`, `GET /scopes/{id}`, `POST /scopes`, `PATCH /scopes/{id}`, `DELETE /scopes/{id}` | The tenant's API scopes: `name`, `displayName`, `description`, `resources`. The name is fixed | `admin.clients.manage` |
| `GET /tenants`, `GET /tenants/{id}` | Lists tenants by id (`limit`, `cursor`), reads one | `admin.tenants.manage` |
| `POST /tenants` | Creates a tenant and invites its first administrator: `slug`, `displayName`, `signUp` (`closed` or `open`), `theme` (see "Themes"), `administrator` (`email`, `firstName`, `lastName`, `language`). Answers 201. If the invitation can't be sent, the answer is a 500 with no problem code, though the tenant and its administrator were created | `admin.tenants.manage` |
| `PATCH /tenants/{id}` | Changes `displayName`, `signUp`, `status` (`active`, `suspended`) or `theme` (`null` for none) | `admin.tenants.manage` |
| `GET /tenant` | The caller's tenant: `languages`, `defaultLanguage`, `accentColor`, `emailSenderName`, `hasLogo`, `mfa`, `passwordMinLength` and the five lifetimes (`null` for the server's; see "How long sessions and tokens last") | `admin.tenant.manage` |
| `PATCH /tenant` | Changes `languages` (replaced whole), `defaultLanguage`, `accentColor` (`#RRGGBB`), `emailSenderName` (at most 64 characters), `mfa` (`optional` or `required`), `passwordMinLength` (8 to 64, for new passwords), or `sessionIdleSeconds`, `sessionMaxSeconds`, `accessTokenSeconds`, `refreshTokenIdleSeconds` and `refreshTokenMaxSeconds`, as a merge patch: `null` clears the color or the sender name, and puts a lifetime back to the server's. Answers the settings | `admin.tenant.manage` |
| `PUT /tenant/logo`, `DELETE /tenant/logo` | Sets the logo, the image as the body with its `Content-Type` (`image/png`, `image/jpeg` or `image/webp`, at most 200 KB), or removes it. Answers 204 | `admin.tenant.manage` |
| `GET /tenant/email-templates` | The tenant's own templates: `message`, `language`, `updatedAt`. Answers `{"items": [...]}` | `admin.tenant.manage` |
| `GET /tenant/email-templates/{message}/{language}` | The template in effect: `subject`, `body`, and `custom` (whether it's the tenant's own) | `admin.tenant.manage` |
| `PUT /tenant/email-templates/{message}/{language}` | Saves the tenant's template: `subject`, `body`. Answers the template | `admin.tenant.manage` |
| `DELETE /tenant/email-templates/{message}/{language}` | Goes back to AuthServer's template. Answers 204 | `admin.tenant.manage` |
| `GET /connections`, `GET /connections/{id}` | Lists the tenant's connections to sign-in providers, reads one: `kind`, `name`, `issuer`, `clientId`, `domains`, the rules, and `redirectUri`, to register at the provider. For `saml`, instead of `clientId` and `redirectUri`: `signInUrl`, `certificates` (`thumbprint`, SHA-256, and `endsAt`), `subjectAttribute`, and the two addresses to register, `entityId` and `acsUrl`. For `ldap`, instead of `issuer`, `clientId` and `redirectUri`: `host`, `port`, `accountName`, `baseDn`, `directoryType`, `maxWrongPasswords` and `certificates`. Never the secret, nor the service account's password | `admin.connections.manage` |
| `POST /connections` | Creates a connection: `kind` (`entra`, `google`, `oidc`, `saml` or `ldap`), `name`, `clientId` and `clientSecret` (for the first three), `domains`, `directoryId` (for `entra`), `issuer` (for `oidc`), for `saml` either `metadata` (the provider's document, as text) or `issuer`, `signInUrl` and `certificates` (one to five, PEM or base64), with an optional `subjectAttribute`; for `ldap`, `host` and `port` (default 636), which the server's operator must allow, `accountName`, `accountPassword`, `baseDn`, `directoryType` (`active_directory` or `other`), and optionally `maxWrongPasswords` (default 5) and `certificates` (the directory's authorities); and optionally `createUsers`, `required`, `trustsSecondFactor` (default `false`) and `enabled` (default `true`). Answers 201 | `admin.connections.manage` |
| `PATCH /connections/{id}` | Changes `name`, `clientId`, `clientSecret`, `domains` (replaced whole) or the rules; for `saml`, `signInUrl` and `certificates` (replaced whole), or `metadata`, a new document of the same issuer in place of both; for `ldap`, `host`, `port`, `accountName`, `accountPassword`, `maxWrongPasswords` and `certificates` (an empty list: those that the system trusts), where a change of `host`, `port` or `certificates` needs `accountPassword` too. The kind, the issuer, the subject attribute, the base and the directory's type are fixed | `admin.connections.manage` |
| `DELETE /connections/{id}` | Deletes the connection and its users' links. Answers 204 | `admin.connections.manage` |

Users have a `status`: `invited` (no way to sign in yet: invited, or registered without having used the link), `active` (a password, or a
link to the tenant's own provider) or `disabled`, `mfaEnabled`, whether they have an authenticator app, `mfaRequired`, whether a second factor is required of them (the
user's own setting, not the tenant's `mfa`), and `passkeyCount`, how many passkeys. The audit events tell
an invitation (`user.created`) from a registration (`user.registered`). Errors are problem details (RFC 9457) with a stable `code`, such as `user.email_taken` (with the existing user's `userId`), `user.not_found`, `validation_failed` or
`email.not_sent`.
A client that sends too many requests, 1,200 a minute by default with its token requests included, gets a 429 with the code
`rate_limited`: wait for the seconds in `Retry-After`, then try again. The token endpoint answers 429 with the error
`temporarily_unavailable` ([ADR-0023](docs/adr/0023-rate-limits-and-one-answer-for-refused-sign-ins.md)).
The API's JSON doesn't depend on the host app's settings, and it refuses unknown members and `null` in lists. Answers are
never cached (`Cache-Control: no-store`).

- A given `id` must be free on the whole server, not only in the tenant (`user.id_taken` otherwise).
- The API reads AuthServer's own administrators but doesn't change or erase them (`user.protected`): the console does.
- `PATCH` takes `application/json` or `application/merge-patch+json`. A member left out stays as it is.
- A new email address is unverified: the user name follows it, the user's sessions, tokens and pending links end, and they sign
  in again once they verify it. Send them a `verify_email` link. Another user's address answers `user.email_taken`. A verified
  old address gets an email saying the address changed, without the new one or a link
  ([ADR-0011](docs/adr/0011-administrator-takeover-safeguards.md)); if it can't be sent, the change still stands.
- Erasing a user ends their sessions, deletes their grants, tokens, links, claims and logins, and wipes their row. The row stays,
  so their id never becomes anyone else's `sub` (`user.id_taken`); their email address is free for a new account. From then on
  the API answers `user.not_found`. Erase what your product keeps under their `sub` too.
- The API never grants an admin scope (`validation_failed`), and leaves a client that holds one, itself included, to the console
  (`client.protected`). When the console gives a client its first admin scope, it replaces the client's secret and shows the
  new one once, so a secret the API returned never calls the admin API. A public client has no secret to replace (`client.no_secret`). An API scope that a client is allowed
  isn't deleted (`api_scope.in_use`, with the `clientIds`): take it off those clients first. Other codes: `client.not_found`,
  `client.id_taken`, `api_scope.not_found`, `api_scope.name_taken`, `tenant.not_found`, `tenant.slug_taken`,
  `email_template.not_found` (a message or a language AuthServer doesn't have), `connection.not_found`, `connection.domain_taken`
  (a domain belongs to one connection of the tenant) and `connection.too_many` (20 at most, with 100 domains each).
- `admin.tenants.manage` works only at `/t/system/api/admin/v1`. The operators' tenant stays active and closed to sign-up.
  `admin.tenant.manage`, without the "s", is any tenant's own settings, in that tenant.
- `admin.connections.manage` is as sensitive as the users it lets in: give it to a client of its own, or make connections in the console.
- To invite a user who registered themselves but never used their link, send both actions, not `verify_email` alone: they
  have no password yet ([ADR-0019](docs/adr/0019-registration-sets-the-password-through-its-link.md)).

### Audit events

Each tenant records what happens to its accounts and settings ([ADR-0006](docs/adr/0006-audit-events.md)): sign-ins and why
they failed, lockouts, blocked passwords, sign-outs, sessions ended, registrations, links issued and used, sign-ins to apps, revocations,
changes made through the console or the admin API, password and email changes users make themselves, authenticators set up and
removed, recovery codes made and used, passkeys added and removed, connections to sign-in providers and users' links to them, a password or code refused when the console or the account
pages asked for it again, and rate limits reached (`request.limited`, once per window; its reason names the limit). Each event says who acted (a user, a service client, an operator, an
operators' service client, `anonymous` or `system`), on what, from which IP address, and with which client. Events hold ids and codes, never an email
address, a name or anything a person typed. The database refuses to change or delete them. Read them in the console's
**Audit** page or with `GET /audit-events`.

Events are kept for a year, or for as long as `AuditRetention` says, in every tenant of the server. Five minutes after it starts,
and then every hour, the server deletes the older ones, suspended tenants' included, and logs how many per tenant. That's the one way an event goes: the database refuses
to delete any other. Lowering the setting deletes what's past the new time within the hour, for good: copy what you must keep first
(`GET /audit-events`, tenant by tenant).

A service client can also get tokens for your own APIs: give it their API scopes. Its tokens' `sub` is its client id, and
AuthServer refuses client ids that are GUIDs, as users' ids are. An API that accepts both tells a service's token by `sub`
being equal to `client_id`.

## Tests

```bash
dotnet test
```

The integration tests and the contract suite start PostgreSQL in Docker through Testcontainers, and the integration tests an OpenLDAP too.

[CI](.github/workflows/ci.yml) runs on every pull request and on `main`: the build (warnings are errors), `dotnet format
--verify-no-changes`, a check that the migrations match the model, and the tests. A second job builds the container image,
starts it over HTTPS with PostgreSQL, Mailpit and [the contract suite's seed file](deploy/seed/contract-suite.json), with
secrets generated for the run, and runs the contract suite against it.

## Contract suite

`tests/AuthServer.ContractTests` checks what a product relies on, over HTTP only ([ADR-0008](docs/adr/0008-contract-suite.md)):
discovery and signing keys, client credentials, revocation and introspection, every admin API endpoint with its status codes,
problem codes and the members products read, SCIM with the requests that directories send, and the audit events of its own calls. It reads the members it needs and ignores the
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
| `AUTHSERVER_CONTRACT_CLIENT_ID`, `AUTHSERVER_CONTRACT_CLIENT_SECRET` | A service client of that tenant with `admin.users.manage`, `admin.audit.read`, `admin.clients.manage`, `admin.tenant.manage`, `admin.connections.manage` and `admin.scim.manage`, made in its console or by a seed file such as [deploy/seed/contract-suite.json](deploy/seed/contract-suite.json). |
| `AUTHSERVER_CONTRACT_OPERATOR_CLIENT_ID`, `AUTHSERVER_CONTRACT_OPERATOR_CLIENT_SECRET` | Optional: a service client of the `system` tenant with `admin.tenants.manage`. Without it, the tenants tests are skipped. |

- **Use a staging server and a tenant of its own.** The suite creates users at `example.test` addresses, and clients and API scopes
  whose names start with `contract-`, and connections to sign-in providers that don't exist, turned off. It erases the users and deletes the clients, scopes and connections when each test ends, but erased users
  keep their row and their audit events stay. With the operators' client, it also creates tenants named `contract-…` and leaves them
  suspended: tenants aren't deleted. It changes the tenant's accent color, sender name and logo, and its English
  `password_reset` template, and puts back what was there when each test ends.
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
| `Bootstrap:Email` / `Password` | The operators' first administrator, in the `system` tenant, created only when there is none. The password follows the rules in "Passwords", or startup stops. Remove both once you have an administrator. |
| `Seed:Path` | A seed file, applied at startup: absolute, or relative to the content root. See "Seeding". |
| `Smtp:Host`, `Port`, `Security`, `UserName`, `Password`, `FromAddress`, `FromName` | Outgoing email. `Security` is `StartTls`, `SslOnConnect` or `None`. A tenant's email sender name replaces `FromName` for its emails; the address stays `FromAddress`. |
| `AccessTokenLifetime`, `RefreshTokenLifetime`, `RefreshTokenMaxLifetime` | How long an access token lasts, a refresh token unused, and refresh tokens at most from the user's sign-in, in tenants that don't set their own. Defaults: 1 hour, 14 days, 90 days. Bounds: "How long sessions and tokens last". Write a day as `1.00:00:00`: `24:00:00` means 24 days in .NET. |
| `SessionLifetime`, `SessionMaxLifetime` | How long a session lasts unused, and at most from its sign-in, in tenants that don't set their own. Defaults: 8 hours, 1 day. Same bounds and notation. |
| `EmailVerificationLifetime` | How long an email confirmation link works, and registration's link, which also sets the password. Default: 1 day. |
| `InvitationLifetime`, `PasswordResetLifetime` | How long an invitation link and a link to set a new password work, unless the admin API asks for another lifetime. Links asked for with "Forgot your password?" work `PasswordResetLifetime`, whatever they do. Defaults: 7 days, 1 hour. At most 30 days. |
| `EmailChangeLifetime` | How long a link that changes a user's email address works. Default: 1 day. At most 30 days. |
| `LinkRequestInterval` | The shortest time between two links of one kind that users ask for themselves: "Forgot your password?", a new confirmation link, an email change. Registration's link counts as one: "Forgot your password?" sends a new one only after this time, unless registration's email couldn't be sent. Default: 5 minutes. `00:00:00` turns it off; at most 1 day. |
| `AuditRetention` | How long audit events, with their IP addresses, are kept in every tenant; older ones are deleted each hour. Days (`365`), or days and a time (`365.00:00:00`): `24:00:00` means 24 days in .NET, not a day. Default: 365 days. From 1 to 36,500 days (100 years). |
| `Connections:AllowPrivateNetworks` | Lets the server call tenants' sign-in providers at private or local addresses, for a provider on your own network. Default: `false`. Tenants' administrators choose the addresses it calls: never turn it on for a server whose tenants you don't trust with that network. See "Sign-in with a tenant's own provider". |
| `Connections:Directories:0:Tenant` / `Host` / `Port` | An LDAP directory that the server may call for one tenant (its slug), wherever it is; `:1`, `:2`… for more. `Port` is 636 by default. None by default, and the console then doesn't offer LDAP. The server refuses to start when one is malformed. See "Set up Active Directory or another LDAP directory". |
| `Themes:0:Name`, `Colors`, `DarkColors`, `Fonts`, `CornerRadius` | A look that operators can pick for tenants; `:1`, `:2`… for more. As environment variables: `AuthServer__Themes__0__Colors__Accent`, `AuthServer__Themes__0__Fonts__0`. None by default. See "Themes". |
| `RateLimits:FailedSignInsPerIp:Permits` / `Window` | Failed sign-ins, passwords, codes, passkeys and refused answers of sign-in providers (someone who gave up there included), from one IP address in all tenants together (an IPv6 address counts by its /64 network). Default: 100 per 15 minutes. As for each limit with a window: that many at once, then refilled evenly; `Permits` is at most 1,000,000 and 0 turns the limit off; `Window` is from 1 second to 1 day. |
| `RateLimits:ChecksAtOncePerIp` | Password and code checks, and checks of SAML answers, running at the same moment for one IP address; 100 more wait their turn. Directories' passwords have as many places of their own, all directories together, so one that doesn't answer, which holds a place for up to 10 seconds, only holds up other directories' sign-ins from that address: raise it for a large office whose directory is slow. Default: 4. At most 1,000; 0 turns it off. With 0, or a high number, more failures sent at once get past `FailedSignInsPerIp`, and their address stays refused for longer afterwards: each one is paid back first. |
| `RateLimits:SignInsPerEmail:Permits` / `Window` | Sign-in attempts, right or wrong, for one typed email address in one tenant. Default: 30 per 5 minutes. |
| `RateLimits:EmailRequestsPerIp:Permits` / `Window` | "Forgot your password?" and registration forms from one IP address, in all tenants together. Default: 30 per 15 minutes. |
| `RateLimits:RequestsPerServiceClient:Permits` / `Window` | One service client's admin API requests and client credentials tokens. Default: 1,200 per minute. |
| `PublicOrigin` | The server's public address, such as `https://id.example.com` (with the app's path base, if any). Emailed links are built from it. Required outside Development; there, unset means the request's host. Its host is the domain users' passkeys belong to (see "Passkeys"): changing it loses them all, unless `Passkeys:Domain` says otherwise. |
| `Passkeys:Domain` | The domain users' passkeys belong to: the host of `PublicOrigin`, the default, or a parent domain of it, such as `example.com` for `https://id.example.com`. The server refuses to start with any other. Changing it loses every passkey. |
| `DataProtection:Certificate:Path` / `Password` | Not under `AuthServer`, and read by the standalone server only. PFX that encrypts the Data Protection key ring in the database. Required in the `Certificates` mode: the server refuses to start without it. |
| `ForwardedHeaders:KnownProxies` / `KnownNetworks` | Not under `AuthServer`, and read by the standalone server only. The proxies (IP addresses) and networks (such as `10.0.0.0/8`) whose `X-Forwarded-For` and `X-Forwarded-Proto` the server applies. None: those headers are ignored. A network of every address (`0.0.0.0/0`, `::/0`) and `ASPNETCORE_FORWARDEDHEADERS_ENABLED` stop startup. |
| `ForwardedHeaders:ForwardLimit` | Not under `AuthServer`, and read by the standalone server only. How many proxies a request passes through, one after the other. Default: 1. Too low, and a proxy's address counts as every client's. Never higher than the fewest a request can pass through: a client inside a known network could then choose its own address. |
| `Kestrel:Certificates:Default:Path` / `KeyPath` / `Password`, `ASPNETCORE_HTTPS_PORTS` | ASP.NET Core's own: the certificate the server serves HTTPS with, and its port. See "Run it in a container". |

Each tenant's token signing key (RSA, RS256) is made by the server when the tenant first needs it. It's stored in the
database, encrypted with ASP.NET Core Data Protection. The standalone server keeps Data Protection's key ring in the
same database (`auth.data_protection_keys`), so every instance shares it.

Before production:

- Set `AuthServer:PublicOrigin` (the server won't start without it outside Development), so emailed links never follow a
  forged `Host` header. Set `AllowedHosts` to the server's host name too: the issuer is built from the request's host.
- Behind a reverse proxy, name it in `ForwardedHeaders:KnownProxies` or `KnownNetworks` (an app that embeds AuthServer
  configures forwarded headers itself): OpenIddict refuses requests that aren't HTTPS, and audit events record the client's
  address as ASP.NET Core sees it (`HttpContext.Connection.RemoteIpAddress`). **The rate limits count by that address too:** with a
  proxy that isn't named, or more proxies in a row than `ForwardedHeaders:ForwardLimit` says, every user counts as the proxy, and
  100 failed sign-ins in 15 minutes stop everyone's. The server logs a warning, once, when it sees an `X-Forwarded-For` header
  from a proxy that isn't named, or when the address it ends up with is a named proxy's. It can't notice an outer proxy that
  isn't named behind one that is, so check that the audit events show your users' own addresses. The standalone server refuses
  `ASPNETCORE_FORWARDEDHEADERS_ENABLED`, which trusts those headers from any sender; an app that embeds AuthServer shouldn't set it.
- Look at the rate limits if many people reach the server from one IP address, such as a large office: they share
  `FailedSignInsPerIp`. Each instance counts on its own, so three instances allow up to three times the limits, and a restart
  starts the counts again. Lockout is counted in the database, for all instances together.
- Limit floods of cheap requests (pages, discovery documents, token requests) in the proxy or network in front: AuthServer doesn't.
- Connect as a role that owns the `auth` schema but is neither a superuser nor `BYPASSRLS`
  ([deploy/postgres/init](deploy/postgres/init/01-authserver.sql) shows the statements for local runs; use a password of
  your own). PostgreSQL row-level security keeps each tenant's rows apart, and the server refuses to start as a role that
  would skip it, or when a tenant table lacks its policy.
- Use Npgsql's own connection pool, or a pooler in session mode. Not a transaction- or statement-mode pooler, and not
  `No Reset On Close=true`: the server sets the tenant on each connection it opens.
- Back up the Data Protection key ring (`auth.data_protection_keys`) with the database and its certificate. Without them,
  the tenants' signing keys can't be read and every tenant's requests fail, users' authenticator apps stop working (their
  recovery codes still do), and sign-in providers need their client secrets, or a directory's service account its password, typed again. To start over, delete the rows of
  `auth.signing_keys` as a superuser and restart: each tenant gets a new key, and the tokens issued before stop validating.

## Run it inside another app

```csharp
builder.Services.AddAuthServer(builder.Configuration.GetSection("AuthServer"));
builder.Services.AddAuthServerEntityFrameworkCore(connectionString);
builder.Services.AddDataProtection()                     // the app's choice; the key ring must persist
    .PersistKeysToDbContext<AuthServerDbContext>();
// ...
await app.Services.InitializeAuthServerAsync();          // the system tenant, its first administrator, the seed file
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
pass through untouched. Outside a tenant, the server's endpoints (`/connect`, `/api/admin`, `/scim`) and pages (`/Auth`) step aside for the
app's own routes on the same paths; only the error page stays, for the app's exception handler. Inside a tenant, none of the app's
routes answer, its catch-alls and fallbacks included.
The admin API reads its own JSON, with its own serializer options, and authenticates with the named scheme `AuthServer.AdminApi`. Call `UseRouting()`,
`UseAuthentication()` and `UseAuthorization()` yourself, after it: otherwise `WebApplication` adds them first, and the
server refuses `/t/` requests. The server doesn't configure Data Protection, since that's app-wide; its signing keys need
the key ring to survive restarts, and to be encrypted in production. If the app uses ASP.NET Core Identity for its own users,
its security stamp validators and their settings stay its own: the server's check uses `SecurityStampValidatorOptions` named
`AuthServer.Session`, and signing out of the server never touches Identity's other cookies. Two-step sign-in uses its own
cookie scheme, `AuthServer.TwoFactor`, never Identity's two-factor schemes, and Identity's TOTP provider under its own name,
`AuthServer.Authenticator`, so a provider the app registers under Identity's default name stays the app's. Passkeys are checked by
Identity's `PasskeyHandler` with options of AuthServer's own, and kept in its own table: the app's `IdentityPasskeyOptions`,
`IPasskeyHandler<TUser>` and `IdentityOptions.Stores.SchemaVersion` stay its own. Tenants' own sign-in providers go through ASP.NET Core's
OpenID Connect handler, which AuthServer makes for each request with its own options and HTTP client: it registers no scheme and no
`OpenIdConnectOptions`, so the app's `AddOpenIdConnect` is apart. If the app has
passkeys of its own on the same domain, a browser may offer them on AuthServer's sign-in page, which refuses them. If the app sends
a content security policy, AuthServer's pages need `script-src 'self'` for passkeys, and `style-src 'self' 'unsafe-inline'` for a tenant's
theme and accent color, which are in a `<style>` element. AuthServer's password rules
and the app's don't meet either: it neither sets nor reads `IdentityOptions.Password`. To add a check of your own for AuthServer's
users, such as a leaked passwords service, register another `IPasswordValidator<User>` (`AuthServer.Core.Users`): it runs next to
AuthServer's, and its refusal reads "Choose another password." The lockout and confirmed email settings in `IdentityOptions` are
still shared. `AddAuthServer` registers hosted services
that work in the background: one sends the emails of "Forgot your password?", through the app's `IEmailSender` if it
registered one first, and one deletes the audit events past `AuditRetention`, five minutes after
the app starts and then every hour.

AuthServer's pages set the culture of their own requests, to the page's language, and of nothing else. It uses neither
ASP.NET Core's request localization nor `IStringLocalizer`, MVC's localization or Identity's error describer, so the app's
own stay as the app set them. Its texts are in satellite assemblies (`fr/` and `ht/` beside the app's): if the app limits
`SatelliteResourceLanguages`, include `fr` and `ht`. An app in globalization-invariant mode (`InvariantGlobalization`) must
also set `System.Globalization.PredefinedCulturesOnly` to `false`, or every AuthServer page fails: .NET then refuses to make
any culture. The standalone server's image ships ICU. An `IEmailSender` of the app's own gets the tenant's sender name in
`EmailMessage.SenderName`; one that ignores it sends from its own name. A scoped sender is resolved in a scope of the email's
tenant (`ITenantContext`), even when an operator creates a tenant, so it may pick its mail settings by tenant.

For a readiness probe, `builder.Services.AddHealthChecks().AddAuthServerDatabase()` checks that AuthServer's database answers
and holds what startup made. The standalone server serves it at `/health/ready`.

AuthServer's database context tries an operation again when PostgreSQL refuses it for a conflict with another transaction (a
serialization failure or a deadlock). So don't call AuthServer's services inside a transaction of your own on `AuthServerDbContext`,
or inside a `TransactionScope`: EF Core refuses a retrying strategy's operations there.

Emailed links carry their secret in the URL, and so do sign-in providers' answers (a code that works once). A directory's SCIM requests have
people's user names in theirs. Keep `Microsoft.AspNetCore` logging at `Warning` (the standalone server's
default): at `Information`, ASP.NET Core logs every request's URL. HTTP logging, tracing and proxies that record full URLs
would keep them as well.

When an email can't be sent, AuthServer logs the user's id and the exception's type, never the mail server's answer, which
quotes the address ([ADR-0013](docs/adr/0013-when-a-link-email-cannot-be-sent.md)). Your own `IEmailSender` may throw any
exception: AuthServer doesn't pass it on, except a cancellation when the request itself was aborted. `EmailMessage.ToString()`
prints none of the email, since a tenant's subject may hold the recipient's name. Don't add `Include Error Detail=true` to the
connection string: PostgreSQL's error details quote the values, email addresses included, and EF Core logs a failed save with them.

### Your own layout

To put AuthServer's pages in your app's own frame, add the file `Areas/Auth/Pages/Shared/_Layout.cshtml` to your app: it replaces
AuthServer's. Three partial views bring what a layout can't do by itself, and their names stay from one release to the next
([ADR-0037](docs/adr/0037-themes.md)):

| Partial view | Gives |
| --- | --- |
| `_AuthServerHead` | The style sheet, with the tenant's theme and accent color |
| `_AuthServerBrand` | The tenant's logo, or its name |
| `_AuthServerNavigation` | The language picker, the link to the console and "Sign out", each only where it works |

```cshtml
@addTagHelper *, Microsoft.AspNetCore.Mvc.TagHelpers
<!DOCTYPE html>
<html lang="@System.Globalization.CultureInfo.CurrentUICulture.Name">
<head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>@ViewData["Title"]</title>
    <partial name="_AuthServerHead" />
</head>
<body>
    <header class="topbar"><partial name="_AuthServerBrand" /><nav><partial name="_AuthServerNavigation" /></nav></header>
    <main>@RenderBody()</main>
</body>
</html>
```

The layout is for every page, the console and the error page included. The error page may show an error of the database, so read
nothing stored in the layout. Replacing a whole page works the same way, by its path under `Areas/Auth/Pages`, but pages' models and the
style sheet's classes may change in any release: check such a page at each upgrade.

Issues and pull requests are welcome.
