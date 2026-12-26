# ADR-0025: Short common words, and what a password check does

- **Status:** Accepted
- **Date:** 2026-12-26
- **Deciders:** Project owner
- **Related:** amends [ADR-0024](0024-password-policy.md) (its list, and what it says of the hasher and of one's own words); the
  cost of a check under [ADR-0023](0023-rate-limits-and-one-answer-for-refused-sign-ins.md)'s limits; [vision](../vision.md)
  (ADR-0024's follow-ups and its security review)

## Context

ADR-0024 was built and merged on 2026-12-26. Building it and its security review showed two places where its text and the code
differ. An accepted ADR doesn't change, so both need this one.

### Digits still hide the most common words

ADR-0024 says that digits and symbols around a word don't hide it. A password is looked up as typed, then without the digits, symbols
and spaces at its two ends. But the list only has passwords of 8 characters or more, and most of the most used words are shorter.

| Password | Word looked up | Today |
| --- | --- | --- |
| `Sunshine2026!!!` | `sunshine` | Refused |
| `Dragon123456789!` | `dragon` | Accepted |
| `Qwerty2026!`, in a tenant at 8 characters | `qwerty` | Accepted |

Longer words don't have this gap. The UK NCSC's list of the 100,000 most used passwords has 6,983 whose word has 8 characters or more,
with digits or symbols around it. 376 are accepted today, mostly people's names and random text.

### What was measured

On 2026-12-26, with ADR-0024's two sources. As in ADR-0024, the score comes from the NCSC's list, which AuthServer's
isn't built from. "Missed" counts the NCSC's most used words of 4 to 7 characters that would still be accepted with
digits around them, unless the whole text is on the list.

| Words taken from each source | Added to the list | Missed of the first 1,000 | Missed of the first 5,000 | File grows by |
| --- | --- | --- | --- | --- |
| None (today) | 0 | 1,000 | 5,000 | 0 |
| 1,000 | 1,331 | 110 | 3,694 | 2 KB |
| 5,000 | 6,568 | 22 | 473 | 11 KB |
| **10,000** | **13,219** | **17** | **118** | **23 KB** |
| 50,000 | 69,580 | 8 | 27 | 129 KB |
| All | 376,730 | 2 | 13 | 730 KB |

- **Where a word comes from matters.** The table takes the word inside every entry, so `dragon123` counts for `dragon`. Taking
  only the entries that are short words themselves misses 40 of the first 1,000 instead of 17, for the same size.
- **Random passwords are hardly touched.** Of 2 million random ones for each length, the 10,000 refuse 64 at 8 characters, 4 at 12 and
  none at 15.
- **Ordinary words are.** Of the 24,412 English words of 4 to 7 letters in a Linux dictionary, they refuse 4,080 when nothing but
  digits and symbols is around them.

### The check does more than ADR-0024 says

ADR-0024 says that the hasher "only normalizes the text to NFC first". The security review found two problems with that, and a third
with one's own words. All three were fixed before the merge, each with a test:

- **Normalizing can be very slow.** NFC sorts the accents and other marks that follow a letter, in a time that grows with the
  square of their number. One sign-in with 200,000 of them, from anyone, took 29.8 s.
- **Some existing passwords stopped matching.** One typed on a device that sends accents as characters of their own had been
  hashed that way, and was then only compared in NFC.
- **A name with digits of its own got through.** In a tenant called Acme 360, `acme360123456789` was accepted: the password lost its
  digits before it was compared, and the name kept them.

## Decision

The list also gets the 10,000 most used words of 4 to 7 characters from each source, and a password is checked as the code does today:
in NFC, as typed too when NFC changes the text, and never normalized past 30 marks in a row.

### The list

- **From each source:** the word inside each entry, which is what ADR-0024's comparison leaves of it, in the entry's order. The first
  10,000 different ones of 4 to 7 characters are added.
- **What it becomes:** 227,536 entries, about 750 KB, still about 15 MB in memory. Same sources and licenses, same script.
- **The rule doesn't change.** The word is already looked up without its ends, so `Dragon123456789!` and `Qwerty2026!` are refused
  once `dragon` and `qwerty` are on the list. A word inside a longer phrase is still fine.
- **Not below 4 characters,** as for one's own words.
- **The text tells the whole reason,** in the three languages: "This password is too common, or a common word with digits or symbols
  around it. A few unrelated words are harder to guess." Today it says that many people use the password, which isn't true of
  `river8274650193`.

### The check (replaces ADR-0024's bullet on the hasher)

- **Hashing:** Identity's hasher, on the text in NFC.
- **Checking:** on the text in NFC and, when that differs from what was typed, on the text as typed too. Both checks always run,
  whatever the account and the answer: stopping at a match would tell a right password by its time, on a locked account for example.
- **So "one hash" in ADR-0023 and ADR-0024 means one for each form of the text.** It's two when NFC changes what was typed, and one
  otherwise. It depends on the text alone.
- **At most 30 marks in a row,** Unicode's own limit for text read as a stream
  ([UAX #15](https://www.unicode.org/reports/tr15/#Stream_Safe_Text_Format)). Past it, the text counts as text that can't be
  normalized: refused in a new password, checked as typed at sign-in.

### One's own words (adds to ADR-0024's third rule)

A word that starts or ends with digits keeps them: `acme360` is found in `acme360123456789`, but not in `acme 8274 6501 93`. A
word made only of digits is found alone or with symbols around it, since any longer number may hold it by chance.

### Regression tests

- **New:**
  - `Dragon123456789!` is refused, and `Qwerty2026!` in a tenant at 8 characters.
  - A phrase made of short common words passes, and so does a word of 3 letters with digits around it.
  - Every entry of the list has at least 8 characters, or is a word of 4 to 7 as the comparison leaves it.
  - The new text shows on both pages that set a password, in the three languages.
- **Already there:** the 30 marks, the time a text of 200,000 marks takes, the number of checks for a right and a wrong password
  in both forms, a password hashed before ADR-0024, and names with digits of their own.

## Consequences

### Positive

- The words that people pad most are refused, at 8 characters as at 15, which makes ADR-0024's sentence true for them.
- Nothing changes in the rules, the database, the settings or the API.
- The ADRs say what the code does, which the outside security review will compare.

### Negative / costs

- **Some strong passwords are refused.** `river8274650193` holds ten random digits and is still "a common word with digits around it".
  ADR-0024 already does this for longer words. Adding a second word is enough.
- **The words are mostly English.** `soleil` and `amour` are on the list. `bonjou` and `lanmou` aren't.
- **What still gets through:** 1 to 3 letters with digits around them (`abc123456789012`), digits inside a word
  (`dr4gon123456789`), and two common words together (`dragonqwerty123`).
- **Text that NFC changes costs two hashes,** about 120 ms instead of 62 here. Anyone can choose to send such text, so the same
  number of requests can cost twice as much. ADR-0023 still limits how many checks run at once.
- **Seed files:** a new user whose password is a padded short word now stops startup, with the reason.
- **The changed French and Creole texts** need a native speaker's review, with the others.

### Follow-ups

- Before the first release, drop the check as typed if no password set before ADR-0024 is worth keeping. "One hash" then holds without
  exception.
- Common Haitian Creole words, if a source with a usable license is found.

## Alternatives considered

| Option | Why not |
| --- | --- |
| Leave the list as it is: the README already says that short words get through | At 15 characters the length does much of the work, and the ceiling stops an attack at 100 tries. But a padded `qwerty` is among the first things anyone tries, and a tenant at 8 characters accepts `Qwerty2026!` |
| 5,000 words from each source instead of 10,000 | A close call: it finds nearly as many of the first 1,000, and refuses 2,311 dictionary words instead of 4,080. But it misses four times as many of the first 5,000, to save 12 KB |
| Every short word of both sources | It doubles the file to find 15 more of the first 1,000, and refuses many more ordinary words: with 50,000 from each source it is already 10,704 of the 24,412 |
| Refuse any single short word with digits around it, without a list | No list to maintain, and no padded word gets through. But it is a rule about character types, which NIST forbids, and it refuses `ada 8274 6501 9384`, which is a good password |
| Drop the check as typed now, so ADR-0024's text is right again | Nothing is released, so it only serves development databases, and dropping it is less code. But ADR-0024 promises that existing passwords keep working, and the check is built, reviewed and timed. It costs one more hash for text that few devices send. It stays a follow-up |
| A longest password, such as 1,000 characters, instead of the limit on marks | Simpler to explain, and it makes the sorting harmless too. But ADR-0024 sets no longest length, and it would need its own text and its own answer at sign-in. Only marks are slow: 4 million ordinary characters take about 0.2 s |
