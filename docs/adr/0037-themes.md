# ADR-0037: Themes

- **Status:** Accepted
- **Date:** 2026-12-29
- **Deciders:** Project owner
- **Related:** extends [ADR-0016](0016-localization-branding-and-email-templates.md) (a tenant's logo and accent color);
  [ADR-0001](0001-tenancy-model.md) (tenancy), [ADR-0007](0007-admin-api-users-clients-scopes-tenants.md) (operators' settings of a
  tenant), [ADR-0009](0009-container-image-and-seeding.md) (the seed file), [vision](../vision.md) (step 10)

## Context

One server signs in the users of several products and organizations. Today a tenant has a logo and an accent color, and the rest of the
look is AuthServer's for everyone. The vision's step 10 asks for "named looks that operators define (colors, font, corners, background,
light and dark), one picked for each tenant, whose own logo and accent color still apply". The owner asked for something like Keycloak's
themes, for several organizations and for products with many tenants. The exit test: "Two tenants of one server show two products'
looks, on their pages and in their emails."

### What Keycloak does

From [its guide](https://www.keycloak.org/ui-customization/themes), read on 2026-12-29:

- A theme is a folder or a JAR on the server, with templates, style sheets, scripts, images and texts. Each realm picks one.
- "A malicious template can run code as the Keycloak process", and "you may need to update your custom template when upgrading to a new
  release".
- A theme may have a dark variant, which follows the setting of the person's system.

Even a style sheet alone is a risk on a sign-in page. It can hide a warning, and it can [send what a form
holds](https://portswigger.net/research/blind-css-exfiltration) to another server, with no script.

### What today's look allows

Measured on 2026-12-29 with WCAG's formula. [Its level AA](https://www.w3.org/WAI/WCAG22/Understanding/contrast-minimum.html) asks for 4.5:1
between text and what is behind it.

- AuthServer's own colors pass: 5.3:1 at least.
- **A tenant's accent color can fail.** It's also the color of links. A yellow such as `#ffd400` has 1.4:1 on white. AuthServer's own
  blue has 2.4:1 on a dark surface such as `#1d2330`, so a dark look makes this common.
- A tenant has one logo, usually made for a white background. Dark letters disappear on a dark bar.

### Emails

[Can I email](https://www.caniemail.com/) estimates that 42% of mail clients support a dark variant (`prefers-color-scheme`, tested in
2023) and 24% a font from a file (`@font-face`, tested in 2023).

### An app that embeds AuthServer

Such an app can replace the pages' layout with its own file at the same path. A trial on .NET 10 on 2026-12-29 confirmed it. But the
tenant's look, the language picker and "Sign out" are internal to AuthServer's layout, so the app's layout loses them. The same trial showed
that the app's layout can include a partial view of the library, even one that uses internal types.

## Decision

A theme is a short list of checked values, never CSS or HTML. Operators define themes in the server's configuration and pick one for each
tenant. The tenant's own logo and accent color still apply.

### What a theme holds

In `AuthServer:Themes`, a list:

| Setting | Values | When it's left out |
| --- | --- | --- |
| `Name` | Lowercase letters, digits and hyphens, as a slug. Unique | Required |
| `Colors` | `Accent`, `Background`, `Surface` (cards, the top bar), `Text`, `Muted` and `Border`, each `#RRGGBB` | AuthServer's own, one by one |
| `DarkColors` | The same six, for people whose system asks for dark | No dark variant: `Colors` for everyone |
| `Fonts` | One to five names, in order: a font of the person's device, or `serif`, `sans-serif`, `monospace` or `system-ui` | AuthServer's list |
| `CornerRadius` | A whole number of pixels, 0 to 16 | 8, as today |

- `DarkColors` needs all its colors but `Accent`, which is the one of `Colors` when it's left out.
- A font name has letters, digits, spaces and hyphens only. AuthServer adds the quotes.
- **Errors and success messages keep AuthServer's colors,** so a warning looks like one in every theme. AuthServer has one set for light
  surfaces and one for dark ones.
- **No font file and no background image** in this version. An image can't be checked for contrast, and some pages have text right on the
  background.

### What startup checks

As for the other settings, the server refuses to start with a bad theme, and says which theme and which value.

- The formats above.
- **Contrast of at least 4.5:1,** in `Colors` and in `DarkColors`: `Text` and `Muted` on `Surface` and `Background`, `Text` on the success
  color, and AuthServer's error color on `Surface` and `Background`.

### Which theme a tenant has

- A tenant has a `theme`, a name or nothing. It's an operators' setting, as its display name is: the console's pages to create and edit a
  tenant, `theme` in the admin API's `POST /tenants`, `PATCH /tenants/{id}` and answers, and `theme` for a tenant in the seed file, which
  counts only when seeding creates it.
- A name that no theme has is refused when it's set, and stops startup in the seed file.
- **A tenant without a theme** has the theme named `default`, if operators define one, else today's look. A server for one product defines
  `default` and picks nothing. `default` is also the look of the error page outside a tenant.
- **A theme that is gone from the configuration** never stops a sign-in: its tenants get the look of a tenant without a theme. The
  console shows the missing name, the log gives it once with the tenant's id, and other changes to the tenant still pass.
- The tenant's own administrators don't pick a theme. `tenant.updated` gets `theme` in its data.

### The tenant's logo and accent color

- **The accent color** replaces the theme's, light and dark. Buttons have exactly that color, with black or white text as today.
- **Links and the outline of the field in use** take a color made from it: the accent color, mixed with the theme's `Text` only as much as
  4.5:1 needs on `Surface` and `Background`. This applies without a theme too, so a tenant with a pale accent color gets darker links.
  AuthServer's own blue doesn't change.
- **The logo** sits on a small white plate when the surface is dark.

### Where it applies

- **Every page of the tenant,** the console included: they share one layout. The values go into the `<style>` element that has the accent
  color today, as CSS variables, with the dark ones under `prefers-color-scheme`. The error page has the look too, since it needs nothing
  more than the tenant and the configuration.
- **Emails:** `Colors`, the fonts and the corners, as inline styles. No dark variant: mail clients that darken emails do it on their own.
- The QR code and the preview of an email keep their white background.

### An app that embeds AuthServer

Three partial views become public names, which stay from one release to the next. An app's own layout includes them:

| Partial view | Gives |
| --- | --- |
| `_AuthServerHead` | The style sheet and the tenant's look |
| `_AuthServerBrand` | The tenant's logo, or its name |
| `_AuthServerNavigation` | The language picker, the link to the console and "Sign out", each only where it works |

AuthServer's own layout uses the same three. No C# type becomes public for this. Replacing a whole page stays possible, but the page's model may
change in any release, and the README says so. The app defines its themes in the same settings, and none of its own pages change.

### Data and tests

- **Data:** one nullable column, `theme`, on `auth.tenants`. No new table.
- **Tests:**
  - the exit test: two tenants with two themes, on a sign-in page and in an email;
  - each bad value stops startup, with text that tries to leave its place in the CSS (`;`, `}`, `</style>`, `url(`) in every setting;
  - contrast: each pair at its limit, and links from many accent colors on light and dark surfaces;
  - the tenant's logo and accent color over a theme, light and dark;
  - a theme that is gone: sign-in works, and other changes to the tenant pass;
  - only operators set a theme, in the console and the admin API;
  - an app with its own layout keeps the look, the picker and "Sign out";
  - without themes, pages differ from today's only in the links of a tenant whose accent color fails.

## Consequences

### Positive

- Each product has its look on one server, and a new tenant needs one choice.
- Nobody writes markup: neither a tenant nor a theme can hide a warning, load something from elsewhere or run code.
- An upgrade can't break a theme's pages, since a theme holds no template.
- Text that can't be read is caught at deployment, not by a user.
- Links become readable for tenants with a pale accent color, with or without a theme.

### Negative / costs

- **Less than Keycloak:** a theme can't move things, add a text or a footer, or bring a script. A product that needs that embeds AuthServer and
  replaces the layout.
- **A new theme, or a change to one, needs a restart** and access to the server's configuration. The console can only pick.
- A product's own typeface shows only on devices that have it installed.
- A brand's colors may miss 4.5:1 by a little. The server then refuses them, and the operator must adjust a shade.
- With no theme, emails take the pages' colors, which differ from today's by a shade.
- An embedding app with a content security policy must allow inline styles (`style-src 'unsafe-inline'`), as the accent color needs already.
  The README doesn't say so today, and will.
- The three partial views are a promise to keep.

### Follow-ups

- A font file per theme (`.woff2`), served by AuthServer, when a product needs its own typeface.
- A theme's own logo, for tenants without one; a second logo of a tenant for dark surfaces.
- Themes in the database, edited in the console, if operators without access to the configuration need them.
- The list of themes in the admin API, if a back end needs it.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Folders with templates and style sheets, as Keycloak has | A template runs code on the server and breaks at upgrades. A style sheet can hide a warning or send away what a form holds. Embedding covers the products that need this much. |
| Style sheets written by operators only | Operators are trusted, but each release could break their selectors, and nothing could check contrast. The page's classes would become a promise. |
| Themes in the database, edited in the console | Every table belongs to one tenant ([ADR-0001](0001-tenancy-model.md)). This one would be read by all of them, so it needs an exception to row-level security. Themes change rarely and are the same in every environment, which suits configuration. A later ADR can add it. |
| Each tenant sets all its colors | It gives no shared look: a product with 200 tenants would set, and later change, each one. Tenants would also have to solve contrast in light and dark. |
| A warning in the log for low contrast | Nobody reads it before users meet the page. |
| Refuse a tenant's accent color that is hard to read | It's their brand's color, and it's fine on a button. One color often can't pass on both light and dark surfaces. |
| The look as a style sheet at its own address | It would work with a stricter content security policy, but the error page couldn't count on it: the address needs the database, and doesn't exist outside a tenant. |
| A dark variant for everyone, without a theme | It would change every tenant's pages with nobody asking. An operator gets it by defining `default` with `DarkColors`. |
