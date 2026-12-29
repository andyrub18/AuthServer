# ADR-0016: Localization, branding and tenants' email templates

- **Status:** Accepted, amended by [ADR-0017](0017-names-only-to-proven-addresses.md) and [ADR-0037](0037-themes.md)
- **Date:** 2026-12-18
- **Deciders:** Project owner
- **Related:** [vision](../vision.md) (step 4, "What it offers", "First consumers"), [ADR-0001](0001-tenancy-model.md) (tenancy),
  [ADR-0003](0003-stored-action-tokens.md) (emailed links), [ADR-0004](0004-admin-api-and-service-clients.md) and
  [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (the admin API; `/tenant` and the templates were left for this step),
  [ADR-0006](0006-audit-events.md) (audit), [ADR-0008](0008-contract-suite.md) (the contract suite),
  [ADR-0011](0011-administrator-takeover-safeguards.md) (the notice to an old address),
  [ADR-0014](0014-self-service-account-pages.md) (forgot password, the email change)

## Context

Every page and email AuthServer shows is English, written in the code: 33 Razor views, and seven emails composed in
`ActionEmail` and `EmailChangedNotice`. Every tenant looks the same: AuthServer's colors, and its name in the top bar.

The vision's step 4 asks for:

- pages and emails in French, Haitian Creole and English;
- each tenant's languages;
- each tenant's branding: name, logo, colors, email sender name;
- tenants' own email templates.

The exit test is "an invitation in Creole, in the tenant's look". The first consumer needs the invitation and the pages in its
users' language, and each tenant's pages in that tenant's branding. The vision's offering chooses a page's language from
`ui_locales`, then the user's setting, then the tenant's default. Its domain model, still *Proposed*, gives a tenant
languages (default and enabled) and branding, and gives an email template a subject and bodies. Its admin API lists
`GET/PATCH /tenant` and `/tenant/email-templates/{message}/{language}` under `admin.tenant.manage`, which ADR-0007 left for
this step.

**Tenants write the templates, and the server renders them.** A template engine that evaluates expressions can be made to reach
the objects it's given: server-side template injection. A body in HTML would need a sanitizer. The vision asked for this ADR
before any engine is chosen, for that reason.

**AuthServer is embeddable.** ASP.NET Core's localization is app-wide:

- `UseRequestLocalization` is middleware, which AuthServer never adds.
- `AddLocalization`'s `LocalizationOptions.ResourcesPath` decides where every `IStringLocalizer` looks for resources. A host app
  that sets it moves AuthServer's resources too.
- MVC's view and data annotations localization are options of the app's MVC.
- Identity's `IdentityErrorDescriber` is one service, shared with a host app's own Identity.

**Haitian Creole, checked with a spike on 2026-12-18** (.NET SDK 10, ICU 74 on Ubuntu 24.04, the base of the image's
`noble-chiseled-extra` variant, which ships ICU):

- `en` and `fr` are predefined cultures; `ht` isn't.
- MSBuild builds no satellite assembly for `Texts.ht.resx`: Creole silently falls back to English.
- With `Culture="ht"` and a `LogicalName` on that item, the satellite assembly is built, and a `ResourceManager` finds the
  Creole text through `new CultureInfo("ht")`.
- ICU has no locale data for `ht`, so its dates and numbers would fall back to ICU's root locale.

**The owner's choices, 2026-12-18:**

- Tenants write plain text with placeholders, and AuthServer makes the HTML.
- Tenants upload their logo to AuthServer.
- Step 4 covers the user pages and the emails; the administration console stays English for now.
- One ADR for the whole step.

## Decision

AuthServer's user pages and emails speak English, French and Haitian Creole, from its own resources, in the languages each tenant
enables. Each tenant sets a logo, an accent color and an email sender name. It may replace any email's subject and body, in any
of its languages, with plain text and fixed placeholders, which AuthServer renders into its own HTML in the tenant's look.

### Languages

- **Shipped:** `en`, `fr` and `ht`. A tenant enables one or more of them, and names one as its default.
  - Existing and new tenants start with English alone, as its default. Their administrators enable the others, as a Keycloak
    realm opts in to its languages.
- **Matching a tag** to an enabled language: the whole tag, else its primary subtag (`fr-CA` gives `fr`, `ht-HT` gives `ht`).
  - A user's language stays any BCP 47 tag, as the admin API accepts today. It counts only when it matches an enabled language.
- **A page's language** is the first of these that matches an enabled language:
  1. the language picked on a page, kept in a cookie;
  2. the `ui_locales` of the authorization request the page serves (its local `ReturnUrl`), in the client's order;
  3. the signed-in user's language;
  4. the browser's `Accept-Language`;
  5. the tenant's default.

  The vision's order is 2, 3 and 5. An explicit pick comes first, since it's the person's own choice over an app's hint.
  `Accept-Language` serves a visitor nobody knows yet, on the sign-in, registration and forgot password pages.
- **Picking a language:** when the tenant enables more than one, every user page shows a small form listing them by their own
  names (English, Français, Kreyòl ayisyen).
  - It posts, with antiforgery, and returns to the same page (a local URL only).
  - It sets the cookie `AuthServer.Language`: the tag alone, path `/t/<tenant>/`, `Secure`, `HttpOnly`, `SameSite=Lax`, a year,
    marked essential since the person asked for it.
  - When the person is signed in, it also saves their language, which their emails then use. That records `user.updated`
    (`fields`: `language`), with the user as the actor.
  - A cookie naming a language the tenant doesn't enable is ignored.
- **`<html lang>`** names the page's language.
- **Discovery** publishes `ui_locales_supported`: the tenant's enabled languages, added through OpenIddict's
  `HandleConfigurationRequestContext.Metadata`. OpenIddict 7.10.1 reads `ui_locales` on a request but has no setting for it.
- **An email's language** is its recipient's: their language when it matches an enabled one, else the tenant's default.
  - It's never the page's, nor the person acting's: an administrator who reads English invites a user in that user's language.
  - This covers every email, forgot password's included.

### Texts

- **Resources:** `.resx` files in English, French and Haitian Creole.
  - The emails' default templates and their renderer live in `AuthServer.Core`, since Core sends the notice to an old address.
  - The pages' texts live in `AuthServer.AspNetCore`.
- **One reader per assembly**, AuthServer's own, over a `ResourceManager`. It takes the language as an argument: emails are
  rendered outside any request, in the recipient's language.
  - Never `IStringLocalizerFactory`, `LocalizationOptions`, MVC's view or data annotations localization, or
    `UseRequestLocalization`: each is app-wide.
  - Each project file gives its `.ht.resx` items `Culture="ht"` and their `LogicalName`, as the spike showed.
- **AuthServer's own pages set the request's culture** to the page's language, through a filter in the Auth area's convention,
  before model binding. Only those requests are affected.
  - Validation attributes take their messages from the resources (`ErrorMessageResourceType`).
- **Core's messages stay English.** The admin API's `detail` and the console show them. A user page maps a failure's stable
  code to its own text.
  - Identity's password errors are mapped by `IdentityError.Code`, with the numbers from Identity's options. Identity's describer
    is never replaced, since a host app shares it.
- **Durations and counts** come from the resources, with each language's plural forms ("1 hour", "2 hours"; "1 èdtan").
- **Dates in emails** stay as today: `yyyy-MM-dd HH:mm UTC`, the same in every language, since ICU has no Creole formats.
- **In scope:** the layout and the user pages:
  - sign-in, sign-out and access denied;
  - registration and forgot password;
  - the link page (`Account/Action`);
  - the account page, and its password and email change pages;
  - the error page.

  The console stays English (follow-ups).
- **Translations:**
  - The French and Creole texts are drafted with the code, and reviewed by a native speaker before a release.
  - A unit test checks that every key exists in every language, and that each translation has the same placeholders as the
    English.

### Branding

- **The accent color:** `#RRGGBB`, or none for AuthServer's own.
  - The layout sets `--accent` from it in a `<style>` element. Only a value matching `^#[0-9A-Fa-f]{6}$` is stored, so nothing
    else can reach the CSS.
  - `--accent-text`, the text on that color, is black or white, whichever contrasts more (WCAG's formula).
- **The logo:** a PNG, JPEG or WebP of at most 200 KB.
  - Its first bytes must match its type. It isn't decoded. SVG is refused: it can carry scripts.
  - It's stored in `auth.tenant_logos`, tenant-owned (row-level security): the tenant, the content type, the bytes, a SHA-256
    for the `ETag`, and when it changed.
  - It's served to anyone at `/t/<tenant>/Auth/Branding/Logo`, with:
    - the stored content type;
    - `X-Content-Type-Options: nosniff`;
    - `Content-Security-Policy: default-src 'none'`;
    - the `ETag`, and `Cache-Control: public, max-age=3600`.
  - Pages show it in the top bar, with the tenant's name as its text alternative.
  - Emails show it through that URL from `PublicOrigin`. Mail clients may hold remote images back until the reader allows them,
    and the tenant's name shows meanwhile.
- **The email sender name:** at most 64 characters, with no control characters.
  - Emails come from `"<sender name>" <AuthServer:Smtp:FromAddress>`. Without a sender name, the server's `FromName` applies.
    The address stays the server's.
  - `EmailMessage` gains an optional `SenderName` property, not a positional parameter, so an embedding app's `IEmailSender`
    that ignores it still compiles and sends. `SmtpEmailSender` uses it.
- **The tenant's display name** stays an operators' setting (ADR-0007).

### Email templates

- **Messages**, by stable code, which the admin API uses:

  | Code | Email |
  | --- | --- |
  | `invitation` | An administrator's invitation |
  | `email_verification` | A link that confirms the address |
  | `password_reset` | An administrator's reset link |
  | `password_reset_requested` | Forgot password, for a verified account |
  | `account_setup_requested` | Forgot password, for an unverified or invited account |
  | `email_change` | The link sent to a new address |
  | `email_changed` | The notice to an old address (ADR-0011) |

  Every email AuthServer sends is one of them. A new email adds a message.
- **A template** is a subject and a body, in plain text, for one message in one language.
  - AuthServer's defaults are in its resources.
  - A tenant's own template replaces the default for that message and language. Templates are stored in `auth.email_templates`,
    tenant-owned (row-level security), unique per tenant, message and language.
- **Placeholders:**

  | Placeholder | Value |
  | --- | --- |
  | `{{tenant}}` | The tenant's display name |
  | `{{first_name}}`, `{{last_name}}` | The recipient's names, or nothing |
  | `{{link}}` | The link, in every message but `email_changed` |
  | `{{expires}}` | How long the link works, in words |
  | `{{changed_at}}` | When the address changed, in `email_changed` only |

- **Rules checked on save:**
  - A body of a link message contains `{{link}}` exactly once. `email_changed` has none.
  - A subject is one line, without `{{link}}`.
  - Any other `{{…}}` is refused, so a typo doesn't reach users.
  - Limits: 200 characters for a subject, 5,000 for a body.
  - The language is one AuthServer ships. A template in a language the tenant doesn't enable is kept, unused.
- **Substitution only:**
  - No condition, loop, filter or expression.
  - One pass: a value that contains `{{link}}`, such as a name, stays text.
- **Rendering:**
  - **The text body** is the body with its values.
  - **The HTML body** is AuthServer's own layout: the tenant's logo and name, and the accent color. The body's paragraphs come from
    its blank lines, with its line breaks kept. Every character the tenant wrote and every value is HTML-encoded.
    `{{link}}` becomes a button in the accent color, labeled with the subject, followed by the address as text.
  - **The subject** gets its values, with control characters removed.
  - A tenant writes no markup, no style and no link of its own: only text.
- **One renderer** in Core composes every email. The AspNetCore layer gives it the tenant's public root, from `PublicOrigin`,
  for the link and the logo, so the notice to an old address carries the tenant's look too.

### Admin API and console

- **`admin.tenant.manage`**, a new admin scope:
  - Reserved like the others: the console or a seed file grants it, never the admin API (ADR-0007), and a client holding it gets
    `ClientService.Protected` for every change.
  - Its policy, `AdminTenantManagePolicy`, requires the scope, as every admin API policy does. Tokens are already the tenant's own:
    each tenant has its issuer and keys (ADR-0001).
- **Endpoints, under `/t/<tenant>/api/admin/v1`:**

  | Endpoint | What it does |
  | --- | --- |
  | `GET /tenant` | The tenant's languages and default, accent color, email sender name, and whether it has a logo |
  | `PATCH /tenant` | Changes those, as a merge patch |
  | `PUT /tenant/logo` | Sets the logo: the image as the body, with its `Content-Type` |
  | `DELETE /tenant/logo` | Removes the logo |
  | `GET /tenant/email-templates` | The tenant's own templates: message, language, when changed |
  | `GET /tenant/email-templates/{message}/{language}` | The template in effect, and whether it's the tenant's (`custom`) |
  | `PUT /tenant/email-templates/{message}/{language}` | Saves the tenant's template (`subject`, `body`) |
  | `DELETE /tenant/email-templates/{message}/{language}` | Goes back to AuthServer's default |

  - An unknown message, or a language AuthServer doesn't ship, answers 404.
  - A refused value answers 400 `validation_failed`, with its errors.
  - JSON goes through `AdminApiResults`, as for every endpoint.
- **The console**, for a tenant's administrators, in English:
  - a Tenant page: languages, accent color, logo, sender name;
  - an Email templates page: each message in each enabled language, edited with a preview rendered from sample values, and
    reset to the default.
- **Audit:**
  - `tenant.settings_changed`, with `fields`;
  - `tenant.email_template_changed`, with `message`, `language`, and `action`: `saved` or `reset`.

  Both are recorded in the tenant's own events. Neither holds what was written.
- **The contract suite** gains `/tenant` and the email templates (ADR-0008's follow-up).

### Migration

One migration:

- `tenants` gains `languages` (`text[]`, not null, default `{en}`), `default_language` (`text`, not null, default `en`),
  `accent_color` and `email_sender_name` (`text`, nullable).
- `tenant_logos` and `email_templates` are new tenant-owned tables, with `EnableTenantRls`.

### Regression tests

- **A page's language:**
  - each step of the order;
  - `ui_locales` read from a sign-in page's authorization request;
  - a language the tenant doesn't enable, from any source, ignored;
  - the cookie's path and flags.
- **An email's language:** an invitation sent by an English-reading administrator arrives in the recipient's Creole, as does
  forgot password's.
- **Rendering:**
  - a tenant's markup and a recipient's name arrive HTML-encoded;
  - `{{link}}` written in a name stays text;
  - a subject loses its control characters;
  - an unknown placeholder, a missing or doubled `{{link}}`, and the limits are refused.
- **The logo:**
  - a file whose first bytes don't match its type is refused, and so is an SVG;
  - it's served with its stored type and `nosniff`;
  - another tenant's logo is never served.
- **The accent color:** anything but `#RRGGBB` is refused.
- **The scope:** `/tenant` is refused without `admin.tenant.manage`, and the admin API never grants it.
- **Resources:** every key in every language, with the same placeholders.
- **The exit test:**
  - A tenant enables Creole, uploads a logo, sets its accent color and writes its own Creole invitation.
  - The admin API invites a user whose language is `ht`.
  - The email is the tenant's Creole text, from its sender name, with its logo and color. Its link works.

## Consequences

### Positive

- **Users read AuthServer in their language,** and the first consumer's invitation arrives in Creole, in its tenant's look.
- **Nothing a tenant writes runs:** no template engine, no sanitizer, no new package. Text is encoded, and the only link is the
  real one.
- **Embedding stays safe:** no app-wide localization service, option, middleware or describer.
- **Emails follow their recipient,** whoever sends them.

### Negative / costs

- **Tenants can't format their emails:** no bold, no layout, no buttons of their own. A web address they write is plain text,
  which many mail clients turn into a link anyway.
- **Three languages for every text from now on.** Creole and French need a native speaker's review before a release.
- **The console stays English** while users see their own language.
- **Logos in emails are remote images,** which many mail clients hold back until the reader allows them.
- **Creole has no regional formats:** AuthServer writes its durations, and its dates in one format for every language.
- **A tenant's administrators can write misleading text** under AuthServer's sender address, to their own tenant's users. They
  could already invite anyone; the links stay AuthServer's.
- **More to maintain:** two tables, a cookie, a scope, eight endpoints, two console pages, and project file metadata for the
  Creole resources.

### Follow-ups

- The console in French and Creole.
- A `locale` claim from the user's language, under the `profile` scope, if a consumer needs it.
- Seed files that set a tenant's languages, branding and templates.
- A test email from the console's template editor.
- The notices the earlier ADRs waited for: a password changed (ADR-0014), a new administrator (ADR-0012). Each becomes a message.
- More colors than the accent, if tenants ask.
- The logo attached to emails (`cid:`) if remote images prove a problem: it changes `EmailMessage` for every embedding app's sender.
- Languages an embedding app adds to the shipped three.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Liquid templates through Fluid (MIT), with HTML bodies cleaned by HtmlSanitizer (MIT) | The owner chose plain text. Two packages, a sanitizer's allow-list to maintain, and an expression language that tenants could probe. |
| Scriban (BSD-2-Clause) or Handlebars.Net (MIT) | The same reasons. Both run more than substitution, and reach .NET members of what they're given unless restricted. |
| Razor for tenants' templates | It compiles and runs C#: no sandbox at all. |
| No tenant templates in this step | Considered with the owner; the vision's step 4 includes them. |
| ASP.NET Core's localization: `AddLocalization`, `IStringLocalizer`, MVC view localization, `UseRequestLocalization` | App-wide services, options and middleware: a host app's `ResourcesPath` would move AuthServer's resources, and AuthServer can't add middleware. |
| JSON files per language, read by AuthServer | A format and a loader of AuthServer's own. `.resx` is what the vision and the project's rules name, and `ResourceManager` handles the fallback; Creole costs two attributes per file. |
| A logo the tenant hosts, given by URL | The owner chose uploads. Every sign-in page and email would fetch it from the tenant's server, which then sees each visit, and pages would have to allow images from any host. |
| Every tenant starts with all three languages | Existing tenants' pages and emails would change language without their administrators' choice. |
| Replacing Identity's `IdentityErrorDescriber` with a localized one | It's one service for the whole app: a host app's own Identity would get AuthServer's texts. |
