# Architecture Decision Records

An ADR records one significant decision: its context, the choice, and its consequences.
They're short, numbered and **immutable once accepted**. To change a decision, write a new
ADR that supersedes the old one, and set the old one's status to `Superseded by ADR-XXXX`.

- Template: [0000-template.md](0000-template.md)
- Create a new one with the `/adr` skill, or copy the template by hand.
- Statuses: `Proposed` → `Accepted` → (`Deprecated` | `Superseded by ADR-XXXX`). `Rejected` is also valid.
  When a later ADR changes only one detail, the old one becomes `Accepted, amended by ADR-XXXX`.

The decisions taken before this folder existed (OpenIddict, ASP.NET Core Identity without its defaults, PostgreSQL with EF Core,
embeddable library, identity only, signed JWT access tokens) are the principles in [CLAUDE.md](../../CLAUDE.md) and
[the vision](../vision.md#2-principles). The first ADR will be the tenancy model (roadmap step 2).

## Index

| # | Decision | Status |
| --- | --- | --- |
