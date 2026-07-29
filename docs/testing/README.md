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
- **Fuzzing** — the parsers (reply parser, address/header/MIME parsers) are
  driven by a deterministic fuzz corpus so a crash or an over-read is
  reproducible.

Determinism is a property under test, not just a convenience: serializing the
same finalized message twice must produce byte-identical output (invariants
MSG-*, SER-001), and feeding a stream split at any boundary must parse
identically (SMTP-REPLY-INV-001, SER-003).

Run them:

```sh
cd smtplib_tests && alr build && ./bin/tests
```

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
