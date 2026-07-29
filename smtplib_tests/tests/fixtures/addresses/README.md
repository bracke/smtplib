# Address / envelope fixtures

Reference vectors for the address and envelope layer (`Smtplib.Addresses`,
`Smtplib.Envelopes`, `Smtplib.Xtext`).

**Provenance / license.** All address and envelope vectors are hand-authored for
this repository from the grammars in RFC 5321 (envelope paths, address
literals), RFC 5322 (mailbox / group syntax), RFC 6531 (SMTPUTF8 local parts),
and RFC 3461 (DSN xtext). They contain no third-party or copyrighted content and
are released under the repository's MIT license.

**Where the vectors live.** The address/envelope vectors are held **inline** in
the AUnit suites `address_tests.adb` and `envelope_tests.adb` (test IDs
`ADDR-*`, `ENV-*`) — ASCII / quoted / UTF-8 local parts, dotted DNS domains,
IPv4 and IPv6 address literals, the null reverse path `<>`, duplicate and
ordered recipients with stable identifiers, and DSN options. This directory
holds no data files today; it is the documented home for a future **imported**
address corpus, which must arrive with its own source + license note.

| Field | Value |
|-------|-------|
| category | addresses |
| source | hand-authored from RFC 5321 / 5322 / 6531 / 3461 |
| license | MIT (this repository) |
| input encoding | UTF-8 / ASCII as declared per vector |
| strictness profile | Strict and Compatible, per test |
| limits profile | default `Resource_Limits` |
| security classification | injection-relevant (CR/LF/NUL rejection), non-secret |
