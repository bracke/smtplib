# Testing

How `smtplib` is tested, how conformance is demonstrated, and how
interoperability is approached.

## Testing guide

The suites are AUnit, under `smtplib_tests/`. They run entirely offline against
**scripted doubles** — a scripted SMTP server, a scripted TLS backend, a
deterministic clock/random/id/boundary provider — so no test needs a network or
real cryptography, and every run is deterministic and reproducible.

Test organization:

- **Unit tests** — one behaviour per test, keyed to an invariant id where
  applicable (e.g. `SMTP-STATE-*`, `HDR-VAL-*`, `TLS-VERIFY-*`, `RETRY-*`,
  `DIAG-*`, `PROG-*`). The invariant registry names the tests that prove each
  invariant.
- **Component / integration tests** — cross-unit behaviour end to end against the
  scripted server (e.g. `SUBMIT-*`, `SRV-*`, `SMTP-DATA-016`).
- **Fixtures** — a corpus under `smtplib_tests/tests/fixtures/` (smtp, addresses,
  headers, mime, authentication, tls, proxies, hostile), with generated
  artifacts under `tests/generated/`.
- **Adversarial suites** (`HOSTILE-*`, `FAULT-*`, `FUZZ-*`) — a hostile-server
  suite, a fault-injection harness, and a deterministic mutation fuzzer. See
  [Adversarial testing](#adversarial-testing) below.

Determinism is a property under test, not just a convenience: serializing the
same finalized message twice must produce byte-identical output (invariants
MSG-*, SER-001), and feeding a stream split at any boundary must parse
identically (SMTP-REPLY-INV-001, SER-003).

Run them:

```sh
cd smtplib_tests && alr build && ./bin/tests
```

## Adversarial testing

Three suites attack the stack the way a hostile peer or a failing environment
would. All are deterministic — no wall-clock randomness (a seeded in-crate
PRNG), no sleeps (explicit synchronization and the manual clock) — and run
offline against the Phase-5 scripted server, the TLS double, and the manual
clock.

### Hostile-server suite (`HOSTILE-*`)

Drives the full session / transaction / auth stack (and, where a bound lives,
the parser directly) against a scripted server exhibiting each hostile
behaviour, and for each asserts the security envelope: **bounded loops and
allocation** (no runaway), **no exception escape** (a structured result/error
instead), **no leaked session / spool / secret**, a **stable outcome
classification**, and **close-on-uncertainty** (a desynced or uncertain session
ends `Must_Reconnect` or closed, never reused). Scenarios: an incomplete
greeting (connection closes mid-220); an over-long multiline reply (rejected
bounded); oversized capability line/count; a 334 auth-challenge loop (bounded
abort); a challenge over the size limit; slow, fragmented, clock-driven I/O (the
deadline fires); a close after the DATA terminator (→ `Unknown`) and after
`BDAT LAST` (→ `Unknown`); invalid UTF-8 in reply text (handled, decisions rest
on the code); inconsistent multiline codes (strict reject); pre-TLS plaintext
capabilities that never survive the STARTTLS boundary; an unsolicited following
reply that is never merged into the current one; and a reply flood parsed one at
a time. No auth error ever carries a secret octet.

### Fault-injection harness (`FAULT-*`)

Injects failures at the injection points and asserts graceful, structured
handling plus resource cleanup: connection **read failure** (greeting phase),
**write failure** and **partial write** (EHLO phase); **content-source failure**
mid-DATA (the transaction fails safely and the source is closed — no leak);
**octet-sink failure** at each output position during serialization (every
refusal fails deterministically with a structured outcome and no exception);
**cancellation** at the open, transaction, and quit phases (a cancelled
transaction is never `Accepted` and advises a reconnect; QUIT always leaves the
session `Closed`); and **deadline** expiry at the greeting phase. Each asserts
exactly one terminal outcome, that handles are closed, that no secret leaks into
an error, and a safe reuse classification.

### Deterministic mutation fuzzing (`FUZZ-*`)

A seeded fuzzer (a fixed PRNG seed list — no OS randomness, so runs reproduce)
mutates a recorded seed corpus and feeds it to each parser target — the reply
parser, capability parser, enhanced-status parser, address parsers, header value
validation, MIME media-type/parameter parsing (including the RFC 2231 extended
encoding), xtext decode, base64 decode, quoted-printable decode, and the proxy
CONNECT / SOCKS5 reply parsers. For **any** input the target must never raise,
never over-read, always terminate, and return a structured result (accept or a
bounded error); base64 and xtext additionally round-trip exactly. A
minimization helper (`Fuzz_Support.Minimize`, exercised by `FUZZ-MIN-001`)
shrinks a failing input to a minimal reproducer.

The seed list and per-target corpus are recorded in
[`../../smtplib_tests/tests/fixtures/hostile/fuzz_seeds.md`](../../smtplib_tests/tests/fixtures/hostile/fuzz_seeds.md),
which also documents how to run a longer campaign (raise `Default_Rounds` in
`fuzz_tests.adb`). The default campaign is bounded and fast. To date the fuzzer
has found no library defect; a real crash/over-read/unbounded case would be
minimized, added as a regression fixture there, and the library fixed.

## Conformance guide

Conformance is demonstrated against the **invariant registry**
([`../architecture/invariants.smtplib`](../architecture/invariants.smtplib)),
which is the authoritative statement of every release-critical property. Each
entry records how it is enforced (type-system / contract / runtime-check /
construction / review), the unit and integration tests that prove it, its proof
status, and a `release-gate-status`:

| Status | Meaning |
|--------|---------|
| `planned` | not yet enforced. |
| `enforced` | code plus a green unit test. |
| `proven` | additionally covered by proof or a durable/adapter conformance test. |

`tools/check_smtplib` verifies every registry entry is well-formed and complete
(each has the required fields). The registry maps directly to the relevant RFCs
(5321/5322, 6531/6532, 2045-2047, 3461/3463, 4954, 3207, 4616, 5802, 7628, …)
through the invariants they embody; the fixture corpus carries the concrete
vectors.

## Interoperability guide

Interoperability is pursued three ways:

1. **Conservative-by-default serialization.** The default `Modern_Compatible`
   profile keeps the transport ASCII and encodes non-ASCII header text as RFC
   2047 encoded words, so a legacy receiver interoperates without SMTPUTF8. Opt
   into `Native_Utf8` only when you know the path supports RFC 6531/6532.
2. **Capability-driven behaviour.** The client acts only on capabilities the
   server actually advertises (SIZE, PIPELINING, CHUNKING/BDAT, 8BITMIME,
   BINARYMIME, DSN, SMTPUTF8, STARTTLS, AUTH mechanisms). Duplicate or conflicting
   capabilities are resolved leniently in Compatible mode (with a warning) and
   strictly in Strict mode. Unknown capabilities are preserved verbatim and never
   acted on.
3. **Live provider tests (opt-in).** Tests against a real SMTP provider remain
   **opt-in** because they require credentials and may send real email. They are
   never part of the default or release gate.
