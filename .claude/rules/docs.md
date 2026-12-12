---
paths:
  - "docs/**"
  - "README.md"
---

# Documentation conventions

- **Vision** (`docs/vision.md`): what AuthServer offers, its glossary and its roadmap. Living document: update "Last reviewed" when you change it.
  A glossary change ripples into code names, so call it out.
- **ADRs** (`docs/adr/`):
  - Use `0000-template.md` and the next free number, with a kebab-case file name. Status starts as `Proposed`; the project owner accepts.
  - Once an ADR is `Accepted`, its content doesn't change. Only the status line may (`Superseded by ADR-XXXX`). Changes go in a new ADR.
  - Every ADR lists at least two real alternatives, each with the reason it lost. A library comes with its license.
  - Add every new ADR to the index in `docs/adr/README.md`.
- **README:** how to run, connect an app, configure and embed. Its configuration table lists every setting the code reads.
  Change it in the same change as the code.
- **Generic, not a consumer's.** Docs describe AuthServer for any product. A consumer (such as SGC) is named only in the vision's
  "First consumers" section, as the source of a requirement.
- **Style:** plain English, short sentences, absolute dates (`YYYY-MM-DD`), tables for comparisons, relative links,
  real headings, blank lines around lists, tables and code blocks.
