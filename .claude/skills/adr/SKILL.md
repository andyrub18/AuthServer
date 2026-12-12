---
name: adr
description: Draft a new Architecture Decision Record in docs/adr/ from the project template, with the next number. Use when a decision changes the data model or tenancy, the protocol surface, the public API of the library, adds a non-trivial dependency or an infrastructure service, or when an implementation would deviate from CLAUDE.md or an accepted ADR.
argument-hint: <decision title>
---

# Draft an ADR

Decision to record: **$ARGUMENTS**

1. **Number:** list `docs/adr/` and take the next free four-digit number. File name: `NNNN-<kebab-case-title>.md`.
2. **Context:** read `docs/adr/0000-template.md`, `docs/adr/README.md`, the related ADRs, and the relevant parts of `docs/vision.md`.
   If the decision touches existing code, read that code too. If it depends on what a library can do (OpenIddict, Identity, EF Core),
   check it in the library's documentation or source, or with a spike, and say which version you checked.
3. **Drivers:** if the forces behind the decision (requirements, constraints, what hurts today) aren't clear from the conversation and the docs,
   **ask the user**. Don't invent them.
4. **Write it:**
   - `Status: Proposed`, today's date, links to related ADRs.
   - **Context:** factual and specific to AuthServer: reused by several products, embeddable or standalone, multi-tenant, identity only.
   - **Decision:** one sentence, then the details an implementer needs.
   - **Consequences:** positive and negative, and follow-ups.
   - **Alternatives:** at least two real options, each with the concrete reason it lost. For a library, its license.
5. **Index:** add a row to the table in `docs/adr/README.md`.
6. **Supersession:** if it replaces an accepted ADR, say so in the new one. Don't touch the old one until the user accepts the new one;
   then change only its status line to `Superseded by ADR-NNNN`.
7. **Report:** the decision and its main trade-off in a few lines, then ask the user whether to mark it `Accepted`.
