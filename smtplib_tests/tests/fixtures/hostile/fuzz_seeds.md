# Deterministic fuzz seed list (Phase 21b)

The `FUZZ-*` suite (`smtplib_tests/src/fuzz_tests.adb`) is a **deterministic,
seeded** mutation fuzzer. It uses **no operating-system randomness**: every run
is a pure function of a fixed integer seed list plus a per-target corpus of seed
inputs, so any failure is reproducible and can be minimized to a regression
fixture.

## Fixed PRNG seeds

The generator is an xorshift64\* in `Fuzz_Support` (`smtplib_tests/src/fuzz_support.ads`).
The default campaign iterates every mutation kind under each of these fixed
seeds:

| # | seed (hex) |
|---|------------|
| 1 | `0x9E3779B97F4A7C15` |
| 2 | `0x243F6A8885A308D3` |
| 3 | `0x13198A2E03707344` |
| 4 | `0xA4093822299F31D0` |
| 5 | `0x082EFA98EC4E6C89` |
| 6 | `0x452821E638D01377` |
| 7 | `0xBE5466CF34E90C6C` |
| 8 | `0xC0AC29B7C97C50DD` |

Mutation kinds (`Fuzz_Support.Mutation_Kind`): bit flip, byte insert, byte
delete, truncate, duplicate, length-field corruption, control injection, NUL
injection, over-length amplification, boundary-value substitution, CR/LF
mutation. Every mutated input is bounded to `Max_Fuzz_Len = 2048` octets.

## Per-target seed corpus

Each parser target is seeded from a small set of representative valid/near-valid
inputs, which are then mutated. The corpus lives in `fuzz_tests.adb` (the
`*_Seeds` vectors); a summary:

- **reply parser / enhanced status** — `250 OK`, a two-line `250` reply,
  `550 5.7.1 Access denied`, `421 shutting down`, `334 `, a code-mismatch reply.
- **capability parser** — `SIZE 1000000`, `AUTH PLAIN LOGIN SCRAM-SHA-256`,
  `STARTTLS`, `PIPELINING`, `8BITMIME CHUNKING BINARYMIME`, an unknown token.
- **xtext** — `hello`, `a+2Bb+3Dc`, `rfc822;user@example.com`.
- **base64** — `aGVsbG8=`, the empty string, a longer payload, `====`.
- **quoted-printable** — `Hello=20World`, a soft-wrapped `=E2=82=AC` line,
  `plain text`.
- **address parsers** — `user@example.com`, `<bob@[192.0.2.1]>`, a quoted local
  part, the null path `<>`, a dotted domain.
- **header value validation** — a normal subject, `Subject`, `<abc@example.com>`.
- **MIME media-type / parameter (RFC 2231)** — `textplain`, `name=file.txt`,
  `application octet-stream` (split into type/subtype and name/value).
- **proxy CONNECT / SOCKS5 reply parsers** — an HTTP `200`, an HTTP `407`, and a
  raw SOCKS5 reply, replayed over a mock connection.

## Per-target invariant

For **any** input a target must **never raise**, **never over-read**, **always
terminate**, and return a **structured result** (accept, or a bounded error).
`Run_Target`/`Guarded` enforce the "never raises" half and print a hex
reproducer on any escape; the `Call_*` bodies assert the structured-result
properties (consumed within bounds, definite status, and — for base64 and xtext
— exact round-trips).

## Running a longer campaign

The default suite is fast and deterministic (a few iterations per
seed × mutation). To run a longer campaign, raise `Default_Rounds` in
`fuzz_tests.adb` (and/or the proxy-target `Rounds`/`Seed_Count` overrides) and
rebuild:

```sh
cd smtplib_tests && alr build && ./bin/tests
```

Because the seeds are fixed, a longer campaign explores strictly more of the
same reproducible space. If the fuzzer ever finds a crash/over-read, use
`Fuzz_Support.Minimize` (exercised by `FUZZ-MIN-001`) to shrink the reproducer,
then add the minimized octet string as a regression fixture under this directory
and fix the library.
