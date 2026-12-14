# ADR-0005: Token revocation and introspection, with API clients

- **Status:** Accepted (2026-12-14)
- **Date:** 2026-12-14
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) section 6 and roadmap step 3; [ADR-0001](0001-tenancy-model.md) (tenancy),
  [ADR-0002](0002-server-side-sessions.md) (sessions), [ADR-0004](0004-admin-api-and-service-clients.md) (service clients, admin API)

## Context

- **Tokens can't be taken back today.**
  - Access tokens are signed JWTs that apps validate locally through JWKS. Nothing tells them a token was withdrawn.
  - A service client's token is a bearer secret for its whole lifetime (ADR-0004, "Negative").
  - A sign-in client that signs a user out has no way to give its refresh token back.
- **Ending a user's sessions only rotates the security stamp.** That covers "sign out everywhere", an administrator ending sessions,
  a password set through a link, and disabling. The token endpoint then refuses the user's refresh tokens, because it compares
  stamps. Their stored entries stay valid, though, so anything that asks OpenIddict about those tokens hears they're still good.
- **The vision lists both** for step 3: token revocation (RFC 7009) and introspection (RFC 7662).
- **What OpenIddict 7.10.1 does.** I checked its source: the revocation and introspection handlers, token validation and
  `OpenIddictMessage`.
  - Both endpoints are built in, and need no endpoint of ours.
  - **Revocation** marks the presented token's entry revoked, and nothing else. A client may revoke a refresh token only if the token
    was issued to it. For an access token, the client must be the token's presenter or one of its audiences.
  - **Introspection** returns `active`, `iss`, `sub`, `client_id`, `scope`, `exp`, `iat`, `nbf`, `aud`, `jti`, `token_type` and
    `token_usage` to:
    - the token's presenter;
    - for an access token, one of its audiences.

    Only an audience, and only a confidential one, also gets `username` (the token's `name` claim) and the token's other claims: for
    us, `email` and the names when their scopes were granted. `name` falls back to the email address (see the vision's follow-ups).
    Anyone else gets `active: false`.
  - **Both checks are skipped for an access token that names no audience.** Any client with the endpoint's permission may then
    revoke it or introspect it. Here that's a sign-in with no API scope (`openid` alone), or a service token asked for with no scope.
  - When the server validates a token, it checks the token's stored entry, and its authorization's entry (the grant). OpenIddict gives a
    code or refresh token an ad-hoc authorization, which the grant's later tokens share, but only when the sign-in names none.
    **Our authorization endpoint named one:** a permanent authorization per user, client and scopes, created at the first sign-in. So
    every sign-in of a user to a client, on every device, shared one grant.
  - Both endpoints accept public clients, which identify themselves with `client_id` alone.
  - The server logs each request and response at Information. Tokens and secrets are redacted, but personal parameters aren't:
    `login_hint`, and an introspection response's `email` and names. At Trace it also logs every token it creates or validates, its
    payload and its claims, our security stamp claim among them.
- **AuthServer's model** adds four constraints:
  - Tokens' audiences are the resources of the API scopes they were granted (the vision's glossary).
  - Tenants are separate issuers, each with its own keys and token store (ADR-0001).
  - Nothing secret or personal goes in logs (CLAUDE.md, rule 7).
  - The host app's logging is its own (rule 4).
- **The owner chose on 2026-12-14** that APIs introspect tokens, as a new client type. The other option was letting a client
  introspect only its own tokens.

## Decision

**Each tenant gets OpenID's revocation and introspection endpoints, handled by OpenIddict. Sign-in and service clients revoke their own
tokens, and revoking a refresh token ends its grant, which is one sign-in. A new API client type introspects the access tokens issued for
it. Ending all of a user's sessions revokes their grants and tokens, and everything OpenIddict logs is redacted.**

### Endpoints

- `/t/{slug}/connect/revoke` (RFC 7009) and `/t/{slug}/connect/introspect` (RFC 7662). OpenIddict handles them in full, with no
  passthrough to code of ours.
- Each tenant's discovery document lists them. Outside a tenant they don't exist, like every other server endpoint (ADR-0001).

### Revocation

- **Who:** sign-in clients (public and confidential) and service clients get the revocation endpoint permission. API clients don't.
- **Which tokens:** a client revokes only tokens issued to it (their presenter). A handler after OpenIddict's own check refuses
  every other caller, a token's audience included, and so closes the gap for tokens that name no audience. A refused token answers
  200 and changes nothing, as RFC 7009 requires for invalid tokens.
- **Each sign-in is its own grant.** The authorization endpoint no longer attaches a permanent authorization. OpenIddict then gives
  each code an ad-hoc authorization, which the code's refresh tokens inherit.
  - Clients AuthServer creates have implicit consent, and no permanent authorization is recorded for them.
  - **External consent:** a client set to external consent by hand needs the user's consent, recorded outside sign-in as a valid
    permanent authorization covering the scopes. The authorization endpoint checks it before issuing a code. The token endpoint checks
    it again before redeeming a code or a refresh token, so withdrawing the consent (revoking that authorization) ends the client's
    grants. Access tokens already issued run until they expire, unless whoever withdraws the consent also revokes them. The consent is
    never attached to tokens, and ending a user's sessions doesn't withdraw it.
- **Refresh tokens:** revoking one also revokes its grant: that sign-in's authorization and every token issued under it. It's RFC
  7009's SHOULD, and the user's other sign-ins, on other devices, keep working. Two handlers do it, around OpenIddict's own revocation:
  - before it, the authorization (`IOpenIddictAuthorizationManager.TryRevokeAsync`). If that fails (a concurrent update, the
    database), the request is refused with `server_error`: nothing is revoked, and the client tries again. Not `invalid_token`, which
    answers 200 as if it had worked. Once the authorization is revoked, the server refuses all of the grant's tokens;
  - after it, the grant's other tokens (`IOpenIddictTokenManager.RevokeByAuthorizationIdAsync`), as OpenIddict itself does when a used
    refresh token comes back. Done first, this bulk update would change the presented token's concurrency stamp, and OpenIddict's own
    update of that token would fail.
- **Access tokens:** revoking one revokes that token only. A service client's tokens have no grant.
- **Effect:** a revoked token stops working wherever this server validates tokens: refresh, introspection and the admin API.
  A JWT that an app validates on its own keeps working until it expires. An API that must see revocation at once introspects.

### Introspection and API clients

- **A new client type, API:** a product's API (a resource server).
  - It's confidential, with a secret shown once.
  - Its only permission is the introspection endpoint: no grant, redirect URI, home URL or scope.
  - Its client id is the audience it serves. When the client is created, one of the tenant's API scopes must already name that id as
    its API (resource). The admin API's audience, `authserver-admin`, is refused, and GUIDs are refused as for every client (ADR-0004).
- **What it gets:** for an access token whose audiences include it, `active: true` with the token's metadata and claims. For anything
  else, `active: false` and nothing more: another audience's token, a token that names no audience, a refresh token, an expired or
  revoked token, or another tenant's token. A handler after OpenIddict's own check refuses every token the caller isn't an audience of.
- **Nobody else introspects.** Sign-in and service clients don't get the permission, and public clients can't be API clients.

### Ending a user's sessions revokes their grants and tokens

- `SessionService.EndAllAsync` rotates the stamp, deletes the sessions, then revokes every sign-in grant of the user (their ad-hoc
  authorizations, `IOpenIddictAuthorizationManager.RevokeAsync`) and every token (`IOpenIddictTokenManager.RevokeBySubjectAsync`).
  - The grants go first: a token issued in between belongs to a revoked grant, which the server refuses.
  - Permanent authorizations stay: they record external consent, which isn't a session.
  - The two revocations ignore the request's cancellation: once the sessions are gone, the tokens must follow.

  Every path that ends all of a user's sessions gets it:
  - "sign out everywhere";
  - an administrator ending a user's sessions, in the console or the admin API;
  - a password set through an emailed link;
  - disabling.
- Introspection and the admin API then agree with the token endpoint. Signing out of one session revokes nothing: access tokens aren't
  tied to a session.

### OpenIddict's logs

- `TenantServerFactory` gives each OpenIddict transaction a logger that rewrites every entry, failing closed:
  - **Template arguments:** one keeps its value only if its name is on a list taken from OpenIddict's log templates (checked on
    7.10.1): ids, client ids, types, scopes, URIs, parameter and handler names. Anything else shows as `[redacted]`: `Token`, `Claims`,
    `Payload`, and any argument added later.
  - **Requests and responses:** a parameter keeps its value only if it's on a list of protocol parameters: the OAuth and OpenID request
    parameters, the error fields, a token's metadata (`sub` and `client_id` are ids), and JWKS members. A response's discovery
    members (`*_endpoint`, `*_supported`) keep theirs too. Everything else shows as `[redacted]`, tokens included.
  - **Anything else:** an entry that isn't a template keeps only its level, event id and exception. Logging scopes aren't forwarded.
  - **Discovery members** are OpenIddict's own list (`OpenIddictConstants.Metadata`), kept in responses only. A claim that merely
    looks like one (`*_endpoint`, `*_supported`) is redacted.
- Tokens, claims, the security stamp, an introspection response's `email` and names, and a `login_hint` stay out of the logs at every
  level, Trace included. The host's logging configuration isn't touched.
- **Exceptions pass through unchanged**, for diagnosis. At Trace, OpenIddict logs IdentityModel's exception when a token fails
  validation. IdentityModel hides personal data and tokens in its messages unless the host turns on
  `IdentityModelEventSource.ShowPII`. A host that does accepts tokens in its logs.

### Existing clients

- Clients created before this change get the revocation permission the next time they're saved in the console. Their type and
  everything else stay as they are. No deployment exists yet that would need a data migration.

## Consequences

### Positive

- **A client can give tokens back.** A sign-in client revokes its refresh token when the user signs out on one device, which ends that
  sign-in only. A service client revokes a token it no longer trusts.
- **A product's API can check a token live:** revoked, its user disabled, signed out everywhere, or their password reset through a
  link. It does it with a standard RFC 7662 call, with no AuthServer library.
- **One answer everywhere:** what the token endpoint refuses, introspection and the admin API now refuse too.
- **No protocol code of ours.** OpenIddict validates, revokes and introspects. Our code is four small event handlers (two narrow its
  authorized-party checks, two end a grant through its managers), a consent check, the client type's permissions, and a logger
  wrapper.
- **Tenant isolation holds:** another tenant's token fails its signature, its issuer and its entry lookup. An API client with the same
  id in another tenant is another client.

### Negative / costs

- **Local JWT validation still doesn't see revocation.** An API that validates JWTs itself accepts a revoked token for up to the access
  token lifetime (1 hour by default). Seeing it means a call to the server per token, or a cache that brings part of the delay back.
- **An API's client id is tied to its audience.** Renaming the API means a new API scope and a new client.
- **Ending a user's sessions also revokes their `offline_access` refresh tokens' entries.** The stamp already stopped those tokens,
  so the user sees no new effect. It's two more writes per call. Each scans the tenant's tokens or authorizations by subject: no index
  leads with the subject, as in OpenIddict's own schema. That's fine at today's sizes; an index comes if it shows.
- **One authorization row per sign-in** rather than one per user and client. The sweep of revoked and expired entries (follow-ups)
  covers them.
- **No record of implicit consent.** Clients AuthServer creates have implied consent, so nothing lists which clients a user has signed
  in to. A list of a user's grants for the console or the admin API would read the ad-hoc authorizations.
- **Logs show less:** a parameter or argument that isn't on its list, including a new one, appears as `[redacted]` until it's added. At
  Trace, a token's claims never show, which makes debugging a token harder.
- **Existing clients can't revoke until they're saved again.**

### Follow-ups

- [ ] Admin API endpoints for clients (vision section 7) create API clients too.
- [ ] Sweeping revoked and expired token entries and authorizations, tenant by tenant (step 5, with sessions' sweep).
- [ ] Rate limiting on the introspection and revocation endpoints (step 5).
- [ ] A narrow race remains: an authorization request whose session cookie was checked just before "sign out everywhere" deleted the
  session, and which reads the user after the stamp rotation, gets a code and a new grant. Checking at code redemption that the
  code's session (`sid`) still exists would close it.
- [ ] The contract suite checks introspection and revocation from a consumer's side.

## Alternatives considered

| Option | Why not |
| --- | --- |
| A client introspects only its own tokens (no API client type) | The owner chose APIs. Introspection exists for resource servers (RFC 7662). A client checking its own token has no use case among the consumers, and it would see metadata only. |
| Let service clients introspect, with their id as an API scope's resource | One client would serve as both a caller of APIs and an API's identity. Its own tokens and the tokens sent to it would share one id and one secret. |
| Reference access tokens (opaque, always introspected) | Every API would have to call the server on every request, and none could validate tokens locally. It undoes the decision for signed JWT access tokens (CLAUDE.md, vision section 2). |
| Revoke only the presented token (OpenIddict's default) | After a client revokes a refresh token, the grant's other tokens still introspect as active. RFC 7009 says the server SHOULD end them. |
| Make introspection check the user's security stamp, rather than revoking tokens when sessions end | Access tokens don't carry the stamp, and must not (rule 3: nothing of the server's own in tokens). Only revocation reaches them. |
| Keep one permanent authorization per user and client | Revoking one device's refresh token would then end every sign-in of the user to that client. The alternative, revoking only the token, leaves the grant's other tokens active. |
| Revoke all of a user's authorizations when their sessions end | It would also withdraw every external consent they gave, so each external-consent client would refuse them until consent was recorded again. |
| OpenIddict's authorized-party checks as they are | Any client with the permission could introspect or revoke an access token that names no audience, and an API could revoke the tokens sent to it. |
| A deny list of personal parameters in logs | It fails open: a claim added later would reach the logs until someone listed it. |
| Redact only the requests and responses in logs | At Trace, OpenIddict passes tokens, payloads and claims as other arguments. |
| Lower OpenIddict's log level in the Host's settings | It works only for the standalone server: an embedding app logs at its own levels. It would also hide useful Information logs. |
