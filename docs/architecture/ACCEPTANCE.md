# V1 acceptance matrix — smtplib

This document maps **every** release-critical invariant in the registry
[`invariants.smtplib`](invariants.smtplib) and **every** §64 acceptance item to
its evidence: the enforcement point, the unit / integration / hostile / fuzz test
IDs that prove it, GNATprove coverage, and the release-gate status. It is the
machine-checked companion to the registry — the release gate
`tools/check_smtplib` verifies that every referenced test ID below and in the
registry actually exists in `smtplib_tests/src` (stale references fail the gate)
and that every `enforced` / `deferred` invariant is covered by at least one real
test.

## V1 status — honest summary

> **`smtplib` is V1 feature-complete EXCEPT the concrete TLS backend, which is a
> documented deferred seam** ([`TLS-BACKEND-001`](invariants.smtplib), status
> `deferred`).

The stack has no TLS library yet, so V1 ships with no live TLS backend: the
bundled default (`Smtplib.Backends.Default_Tls`) performs no TLS — it fails
closed, and `Configuration.Finalize` rejects any TLS-required setup that relies
on it. Everything else — the full address/envelope, header, MIME, serialization,
spooling, network, SASL, session, transaction, configuration, submission,
pooling, async, and diagnostics stack — is implemented, tested, documented, and
linked to invariants. Two further properties are **best-effort / bounded** and
are listed plainly under [Known limitations](#known-limitations-not-passing),
not marked as passing.

Totals at this revision: **416 AUnit tests green**; GNATprove **515 checks
proved, 0 unproved, 0 justified** at `--level=2`.

## Legend

- **Status** — the registry `release-gate-status`: `enforced` (code + green
  test), `proven` (also covered by proof or a durable conformance test),
  `deferred` (documented future adapter; code fails closed and a test proves the
  fail-closed behaviour), `planned` (not yet enforced).
- **Evidence** — AUnit test IDs (unit; and integration / hostile / fuzz where
  applicable). Every ID is present in `smtplib_tests/src`.
- **Proof** — GNATprove coverage under `spark_smtplib.gpr` (`—` = not a proof
  target; runtime/contract enforced instead).

## Invariant matrix (registry — all entries)

| Invariant | Status | Enforcement point | Evidence (tests) | Proof |
|-----------|--------|-------------------|------------------|:-----:|
| CORE-001 | enforced | `Smtplib.Results` accessors gated by preconditions | CORE-RESULT-001/002/003, ERR-MAKE-001 | — |
| CORE-002 | planned | Pure/Preelaborate foundation, no library state (review) | (review; no test yet) | — |
| CORE-003 | enforced | fixed compile-time capacities, drop-on-overflow | ERR-ARG-002, ERR-CAUSE-002, CORE-WARN-001, DIAG-BOUND-001 | — |
| CORE-004 | planned | UTF-8 semantic text / octet abstractions (review) | (review; no test yet) | — |
| ADDR-001 | enforced | `Smtplib.Addresses` policy-driven compare, no case-fold | ADDR-CMP-001/002, ADDR-LOCAL-006 | — |
| ADDR-002 | enforced | in-library ASCII fold, never C locale | ADDR-DOMAIN-003/004 | — |
| ENV-001 | enforced | `Null_Reverse_Path` distinct typed value | ENV-NULL-001/002 | — |
| ENV-002 | enforced | forward paths carry a mailbox by type | ENV-FWD-001/002 | — |
| ENV-003 | enforced | stable recipient IDs at insertion | ENV-ID-001/002 | — |
| ENV-004 | enforced | order + duplicates preserved, never dedup | ENV-DUP-001/002 | — |
| SER-003 | enforced | codecs + DATA/BDAT framing outside MIME serialization | MIME-B64-002/003/005, MIME-QP-004/005, SMTP-DATA-001/007/009, BDAT-001/004, SER-003-001; *int:* SMTP-DATA-016, BDAT-005 | yes (Transform_Byte) |
| MIME-004 | enforced | encoded words split on UTF-8 boundaries, ≤75 octets | MIME-EW-002/004/005 | — |
| MIME-005 | enforced | folding never emits an illegal fold | MIME-FOLD-002/003/004/005 | — |
| SMTP-REPLY-INV-001 | enforced | parser never over-reads past one reply | SMTP-REPLY-001/002/003/014 | yes (partial) |
| SMTP-REPLY-INV-002 | enforced | over-limit rejected before unbounded growth | SMTP-REPLY-006..012 | yes (partial) |
| SMTP-REPLY-INV-003 | enforced | protocol decisions never read reply text | SMTP-REPLY-005, SMTP-ENH-001/002 | — |
| CAP-INV-001 | enforced | ASCII-fold capability tokens, order preserved | CAP-001..004, CAP-DUP-001..004 | yes (partial) |
| CAP-INV-002 | enforced | post-STARTTLS generation discards pre-TLS caps | CAP-005 | — |
| NET-001 | enforced | limited connection, single owner, stream contracts | NET-WRITE-001/002, NET-CLOSE-001, NET-READ-001; *int:* SRV-GREETING-001, SRV-PREMATURE-001 | — |
| NET-002 | enforced | monotonic-only deadlines, no wall-clock ctor | NET-DEADLINE-001, NET-CLOCK-001, NET-ENDPOINT-001; *int:* SRV-SLOW-001 | — |
| SMTP-001 | enforced | central pure `State_Machine.Evaluate`; typed framing | SMTP-STATE-001..009, SMTP-CMD-006 | yes (partial) |
| HDR-001 | enforced | header values reject CR/LF/NUL/control at construction | HDR-VAL-001/002, HDR-NAME-002, HDR-UNSAFE-002 | — |
| HDR-002 | enforced | only the serializer folds; Headers stores unfolded | HDR-VAL-001, HDR-CUSTOM-001 | — |
| SRC-001 | enforced | stable source capability declaration | SRC-MEM-001/002, SRC-EMPTY-001, SRC-FILE-001, SRC-CB-002, SRC-SER-002 | — |
| SRC-002 | enforced | no endless zero-byte reads (dispatching postcondition) | SRC-MEM-001, SRC-EMPTY-001, SRC-CB-003, SRC-NOZERO-001, SRC-FILE-002; *int:* SRC-WIRE-001 | — |
| HDR-003 | enforced | singleton header multiplicity enforced | HDR-DUP-001, HDR-FROM-001, HDR-LIMIT-001 | — |
| MIME-001 | enforced | flat bounded acyclic arena, limits enforced | MIME-LIMIT-001, MIME-DET-001, MIME-EMPTY-001 | — |
| MIME-002 | enforced | stable multipart child order, deterministic build | MIME-ALT-001, MIME-RELATED-001, MIME-DET-001 | — |
| TXN-005 | enforced | BINARYMIME ⇒ CHUNKING + BDAT (transport requirement) | MIME-XPORT-001, SMTP-PREP-003 | — |
| MIME-003 | enforced | Date/Message-ID/boundaries frozen at finalization | MSG-RETRY-001, MSG-AUTOGEN-001, MSG-BUILD-001 | — |
| SUBMIT-002 | enforced | stable message identity across retries | MSG-RETRY-001, DERIVE-STABLE-001, DERIVE-ORDER-001 | — |
| SER-001 | enforced | deterministic planning + streaming, stable fingerprint | SER-MIXED-001, SER-PLAIN-001, SER-HTML-001 | — |
| SER-002 | enforced | exact planned size verified at stream end | SER-MIXED-001, SER-QP-001, SER-PLAIN-001 | — |
| SER-004 | enforced | sealed message immutable, byte-stable, exact-size | SEAL-001, SPOOL-MEM-001, SPOOL-SPILL-001 | — |
| SPOOL-001 | enforced | secure create + deterministic cleanup (see limitation) | SPOOL-FILE-001, SPOOL-POLICY-001, SPOOL-NAME-001, SPOOL-LIMIT-001, SPOOL-INT-001 | — |
| TLS-001 | enforced | verification on by default; disabling is traceable | TLS-VERIFY-001/002/003 | — |
| TLS-002 | enforced | failed STARTTLS closes, no plaintext fallback | TLS-STARTTLS-003/004, TLS-VERIFY-003 | — |
| TLS-003 | enforced | success discards pre-TLS caps, re-EHLOs | TLS-STARTTLS-002/005 | — |
| PROXY-001 | enforced | proxy credentials never rendered in diagnostics | PROXY-CONNECT-005/006, PROXY-SOCKS5-003 | — |
| PROXY-002 | enforced | HTTP Basic over cleartext requires explicit opt-in | PROXY-CONNECT-005 | — |
| AUTH-001 | enforced | credentials acquired only after final TLS negotiation | AUTH-001, AUTH-ENGINE-003 | — |
| AUTH-002 | enforced | secrets in non-copyable `Secret`, wiped, never logged | AUTH-002, AUTH-SECRET-001 | — |
| AUTH-003 | enforced | mechanisms are pure state machines; crypto via cryptolib | AUTH-SCRAM-001/002, AUTH-ENGINE-001/002 | — |
| SMTP-OPEN-001 | enforced | auto-auth only after final post-TLS EHLO | SMTP-OPEN-003/004/009 | — |
| SMTP-REUSE-001 | enforced | desynchronized/uncertain session never reusable | SMTP-REUSE-001/002, SMTP-STATE-001 | — |
| SMTP-002 | enforced | pipelined replies map to ordered ledger positionally | SMTP-PIPE-001/002 | — |
| TXN-001 | enforced | content only per recipient policy | RCPT-002/003/004 | — |
| TXN-002 | enforced | no accepted recipient ⇒ no content octet | RCPT-004, RCPT-003 | — |
| TXN-003 | enforced | per-recipient outcomes never erased/collapsed | RCPT-002/003, SMTP-PIPE-002 | — |
| TXN-004 | enforced | unknown acceptance stays unknown | SUBMIT-UNKNOWN-001/002, SMTP-DATA-002 | — |
| SUBMIT-001 | enforced | retry only on definite transient non-acceptance | RETRY-001/002/003/005/006/007/009/010/012; *int:* SUBMIT-002/003/004/006/007 | — |
| SUBMIT-003 | enforced | partial success never retried wholesale | RETRY-004; *int:* SUBMIT-005 | — |
| SUBMIT-004 | enforced | complete, bounded attempt history | *int:* SUBMIT-001/002/008 | — |
| CFG-001 | enforced | secure defaults, contradictions rejected at finalize | CFG-001..006, CFG-008..017, CFG-019 | — |
| CFG-002 | enforced | each unsafe choice named, surfaced through results | UNSAFE-001/002, CFG-007/018; *int:* SUBMIT-004 | — |
| POOL-001 | enforced | only verified-reusable sessions pooled | POOL-001, POOL-EXP, POOL-KEY | — |
| POOL-002 | enforced | leased session belongs to exactly one owner | POOL-002, POOL-CAP, POOL-SHUT | — |
| ASYNC-001 | enforced | async delegates to the synchronous engine | ASYNC-001 | — |
| ASYNC-002 | enforced | every handle reaches a terminal state | ASYNC-002 | — |
| ASYNC-003 | enforced | async queue + registry are bounded | ASYNC-003 | — |
| DIAG-001 | enforced | diagnostics/progress have no protocol effect | DIAG-001 | — |
| DIAG-002 | enforced | privacy filtering runs before any sink | DIAG-002, DIAG-REDACT-001/002/003 | — |
| **TLS-BACKEND-001** | **deferred** | default TLS backend fails closed, never fakes TLS | TLS-BACKEND-001/002/003 (fail-closed) | — |
| REL-001 | proven | pure computational core proved AoRTE at level 2 | (proof gate — no unit test) | **yes** |
| NET-BACKEND-001 | enforced | default network backend isolates GNAT.Sockets, honours contracts | NET-BACKEND-001..005 | — |

## §64 acceptance items

Each required item maps to its governing invariant(s) and the test area proving
it. All are implemented and tested **except** as noted under
[Known limitations](#known-limitations-not-passing).

### Transport

| Item | Invariants | Evidence | Status |
|------|-----------|----------|--------|
| plain SMTP | SMTP-001, NET-001 | SMTP-STATE-*, NET-*, SRV-* | pass |
| STARTTLS | TLS-002/003, SMTP-OPEN-001 | TLS-STARTTLS-* | pass (orchestration); needs a TLS backend to complete live |
| implicit TLS | TLS-001, CFG-001 | TLS-VERIFY-*, CFG-* | pass (orchestration); needs a TLS backend to complete live |
| EHLO / HELO fallback | SMTP-OPEN-001 | SMTP-OPEN-* | pass |
| multiline replies / enhanced status | SMTP-REPLY-INV-001/003 | SMTP-REPLY-*, SMTP-ENH-* | pass |
| PIPELINING | SMTP-002 | SMTP-PIPE-* | pass |
| DATA / BDAT / CHUNKING | SER-003, TXN-005 | SMTP-DATA-*, BDAT-* | pass |
| SIZE | SER-002 | SER-QP-001, SER-MIXED-001 | pass |
| 8BITMIME / BINARYMIME | TXN-005 | MIME-XPORT-001, SMTP-PREP-003 | pass |
| SMTPUTF8 | ADDR-001/002, MIME-004 | ADDR-*, MIME-EW-* | pass |
| DSN | ENV-004 | ENV-*, address DSN vectors | pass |
| REQUIRETLS | CFG-001, TLS-001 | CFG-* | pass (policy); live path needs a TLS backend |

### Authentication

| Item | Invariants | Evidence | Status |
|------|-----------|----------|--------|
| PLAIN / LOGIN | AUTH-001/003 | AUTH-PLAIN-001, AUTH-LOGIN-001 | pass |
| SCRAM-SHA-256 | AUTH-003 | AUTH-SCRAM-001/002 | pass |
| SCRAM-SHA-256-PLUS | AUTH-001/003 | AUTH-SCRAM-PLUS-001 | pass (mechanism); live channel binding awaits a TLS backend |
| XOAUTH2 / OAUTHBEARER | AUTH-001/002 | AUTH-OAUTHBEARER-001, AUTH-SELECT-* | pass |
| CRAM-MD5 (optional) | AUTH-003 | AUTH-CRAM-001 | pass |
| mechanism selection / on-demand creds / redaction | AUTH-001/002 | AUTH-SELECT-*, AUTH-SECRET-001 | pass |

### Address / envelope, message / MIME

| Item | Invariants | Evidence | Status |
|------|-----------|----------|--------|
| ASCII / quoted / UTF-8 local parts, DNS domains, IPv4/IPv6 literals | ADDR-001/002 | ADDR-LOCAL-*, ADDR-DOMAIN-*, ADDR-LITERAL-* | pass |
| null reverse path, multiple/duplicate recipients, stable IDs, DSN options | ENV-001..004 | ENV-* | pass |
| typed / custom headers, UTF-8 subjects, encoded words, ext parameters | HDR-001/002/003, MIME-004 | HDR-*, MIME-EW-* | pass |
| text/plain, text/html, multipart alternative/mixed/related, attachments, inline | MIME-001/002 | MIME-ALT-*, MIME-RELATED-*, SER-* | pass |
| base64 / quoted-printable / 7bit / 8bit / binary, nested messages | SER-003, TXN-005 | MIME-B64-*, MIME-QP-*, MIME-XPORT-* | pass |
| Bcc omission, raw serialized sources | MIME-003, SRC-001 | MSG-*, SRC-SER-* | pass |

### Operational, quality

| Item | Invariants | Evidence | Status |
|------|-----------|----------|--------|
| phase timeouts / cancellation | NET-002 | FAULT-*, NET-* | pass |
| reuse / pooling / async | SMTP-REUSE-001, POOL-001/002, ASYNC-001/002/003 | SMTP-REUSE-*, POOL-*, ASYNC-* | pass (see async limitation) |
| partial acceptance / acceptance unknown / safe retries | TXN-003/004, SUBMIT-001/003 | RCPT-*, SUBMIT-UNKNOWN-*, RETRY-* | pass |
| structured diagnostics / privacy filtering | DIAG-001/002 | DIAG-*, DIAG-REDACT-* | pass |
| bounded spooling / sealing | SER-004, SPOOL-001 | SEAL-*, SPOOL-* | pass (see spool limitation) |
| deterministic tests, scripted server, hostile suite, fault injection, fuzzing | — | full suite, HOSTILE-*, FAULT-*, FUZZ-* | pass |
| concurrency tests | POOL-002, ASYNC-002 | POOL-CAP/SHUT, ASYNC-002 | pass |
| GNATprove | REL-001 | `--prove` gate | pass (515/0/0) |
| complete + AI documentation, examples, interoperability | — | `docs/`, `smtplib_examples/` | pass |
| reproducible release, license/provenance audit | REL-002/003 | `--verify-golden`, `--write-manifest`, fixture provenance | pass |

## Known limitations (NOT passing)

These are stated plainly here and in the registry / threat model. They are
**not** marked as passing anywhere.

1. **Concrete TLS backend — deferred** (`TLS-BACKEND-001`, status `deferred`).
   V1 ships no live TLS backend. The default fails closed and configuration
   validation rejects any TLS-required setup relying on it. STARTTLS / implicit
   TLS orchestration, verification policy, and SCRAM-SHA-256-PLUS channel binding
   are implemented and unit-tested against scripted doubles, but a real encrypted
   submission cannot complete until a concrete `Tls_Backend` adapter is injected
   (a documented future seam, exactly like the host/network and crypto/random
   backends). This is the single item that keeps V1 from being *unconditionally*
   feature-complete.

2. **Spool permissions and O_EXCL are best-effort** (`SPOOL-001`). Owner-only
   file mode and truly-atomic exclusive create express intent; the
   deterministic-cleanup and privacy-minimal-bookkeeping guarantees hold, but the
   precise permissions and atomicity depend on a host primitive that is not yet
   wired. Callers must place the spool directory on a private, owner-only path,
   or prefer `Memory_Only` spooling. See
   [`docs/security/temporary-files.md`](../security/temporary-files.md).

3. **Async / pool blocked-checkout deadline** (`POOL-002`). A checkout deadline
   and cancellation are honoured *before* a task blocks (an already-expired
   deadline or tripped token returns immediately). A task already blocked in the
   FIFO waiter queue is released by a returning session, cancellation, or pool
   shutdown — the deadline elapsing *while blocked* does not by itself wake the
   waiter (an inherent limit of the protected-entry barrier). Shutdown always
   releases blocked waiters deterministically, so no waiter is stranded.

## Release-gate status

The one-command gate is `tools/check_smtplib` (Ada-only; invokes no shell/crypto
CLI — it hashes through `cryptolib`).

| Gate | Command | Status |
|------|---------|--------|
| required-surface + dependency-boundary + fixture-provenance + registry consistency | `check_smtplib` (default) | green |
| golden-fixture verify | inside `--release` / `--verify-golden` | green |
| build + run all suites + examples | `check_smtplib --release` | green (416 tests) |
| GNATprove proof | `check_smtplib --prove` | green (515/0/0) |
| reproducible source manifest | `check_smtplib --write-manifest` / `--verify-manifest` | deterministic |

See [`docs/release/README.md`](../release/README.md) for the full gate
description and the target gate set for a tagged public release (deferred until
the rest of the stack ships).
