# Invariant registry -- smtplib

Human-facing index of every release-critical invariant in `smtplib`. It mirrors
the machine-readable registry at
[`docs/architecture/invariants.smtplib`](../docs/architecture/invariants.smtplib),
which carries the full per-entry detail (statement, packages, enforcement,
tests, proof, security relevance).

**Status values:** `planned` (not yet enforced), `enforced` (code + a green unit
test), `proven` (also covered by proof or a durable/adapter conformance test),
`deferred` (the full property is a documented future adapter; the current code
fails closed and a unit test proves that fail-closed behaviour, but the property
itself is not yet provided in this build).

**Groups:** `CORE-*`, `ADDR-*`, `HDR-*`, `SRC-*`, `MIME-*`, `MSG-*`, `CFG-*`,
`SUBMIT-*`, `SMTP-*`, `NET-*`, `AUTH-*`, `TLS-*`, `PROXY-*`, `DIAG-*`.

| ID | Title | Phase | Status |
|----|-------|-------|--------|
| CORE-001 | Errors are values, not exceptions | 1 | enforced |
| CORE-002 | No hidden global mutable state | 1 | planned |
| CORE-003 | External processing is bounded | 1 | enforced |
| CORE-004 | Public semantic text is UTF-8 | 1 | planned |
| ADDR-001 | Local parts are never silently case-folded | 2 | enforced |
| ADDR-002 | Domain comparison is case-insensitive and locale-independent | 2 | enforced |
| ENV-001 | The null reverse path is an explicit typed value | 2 | enforced |
| ENV-002 | Forward paths are never null | 2 | enforced |
| ENV-003 | Recipient identifiers are stable | 2 | enforced |
| ENV-004 | Recipient order and duplicates are preserved | 2 | enforced |
| SER-003 | SMTP framing and content-transfer codecs live outside MIME serialization | 3 | enforced |
| MIME-004 | Encoded words never split a multibyte character | 3 | enforced |
| MIME-005 | Header folding never emits an illegal fold | 3 | enforced |
| SMTP-REPLY-INV-001 | The reply parser never over-reads past one complete reply | 4 | enforced |
| SMTP-REPLY-INV-002 | The reply parser rejects over-limit input before unbounded accumulation | 4 | enforced |
| SMTP-REPLY-INV-003 | Protocol decisions never depend on reply text | 4 | enforced |
| CAP-INV-001 | Capability tokens fold case-insensitively and preserve order | 4 | enforced |
| CAP-INV-002 | A post-STARTTLS capability generation discards the pre-TLS capabilities | 4 | enforced |
| NET-001 | A live connection has exactly one logical owner | 5 | enforced |
| NET-002 | Network deadlines are monotonic, never wall-clock | 5 | enforced |
| SMTP-001 | Only valid protocol transitions occur, invalid rejected before any wire write | 6 | enforced |
| HDR-001 | Header values never contain CR or LF | 7 | enforced |
| HDR-002 | Only the serializer folds headers | 7 | enforced |
| HDR-003 | Singleton header multiplicity is enforced | 7 | enforced |
| SRC-001 | Source capability declarations are stable across the source's life | 8 | enforced |
| SRC-002 | A read never returns endless successful zero-byte reads | 8 | enforced |
| MIME-001 | MIME trees are acyclic and bounded | 9 | enforced |
| MIME-002 | Multipart child order is stable | 9 | enforced |
| TXN-005 | BINARYMIME requires CHUNKING and BDAT | 9 | enforced |
| MIME-003 | Date, Message-ID, and boundaries are frozen at finalization | 10 | enforced |
| SUBMIT-002 | Message identity is stable across retries | 10 | enforced |
| SER-001 | Serialization is deterministic | 11 | enforced |
| SER-002 | Exact planned size is verified | 11 | enforced |
| SER-004 | A sealed message is immutable, byte-stable, repeatable, and exact-size | 12 | enforced |
| SPOOL-001 | Spool files are securely created and deterministically cleaned up | 12 | enforced |
| TLS-001 | TLS verification is on by default and disabling it is traceable | 13 | enforced |
| TLS-002 | A failed STARTTLS closes the connection with no plaintext fallback | 13 | enforced |
| TLS-003 | A successful STARTTLS discards pre-TLS capabilities and re-EHLOs | 13 | enforced |
| PROXY-001 | Proxy credentials are never exposed in diagnostics | 13 | enforced |
| PROXY-002 | HTTP Basic over a cleartext proxy requires an explicit opt-in | 13 | enforced |
| AUTH-001 | Credentials are acquired only after final security negotiation | 14 | enforced |
| AUTH-002 | Secrets never enter diagnostics | 14 | enforced |
| AUTH-003 | Authentication mechanisms cannot access network directly | 14 | enforced |
| SMTP-OPEN-001 | Automatic authentication happens only after the final post-TLS EHLO | 15 | enforced |
| SMTP-REUSE-001 | A desynchronized or uncertain session is never classified reusable | 15 | enforced |
| SMTP-002 | Pipelined replies map to the ordered command ledger deterministically | 16 | enforced |
| TXN-001 | Content is sent only per the recipient policy | 16 | enforced |
| TXN-002 | No accepted recipient means no content | 16 | enforced |
| TXN-003 | Per-recipient and overall outcomes are never erased or collapsed | 16 | enforced |
| TXN-004 | An unknown acceptance stays unknown | 16 | enforced |
| SUBMIT-001 | Automatic retry requires a definite transient non-acceptance | 17 | enforced |
| SUBMIT-003 | A partial success is never retried wholesale | 17 | enforced |
| SUBMIT-004 | The submission attempt history is complete | 17 | enforced |
| CFG-001 | Configuration finalization enforces secure defaults and rejects contradictions | 17 | enforced |
| CFG-002 | Unsafe choices remain traceable through configuration and submission results | 17 | enforced |
| POOL-001 | Only verified-reusable sessions are pooled | 18 | enforced |
| POOL-002 | A leased session belongs to exactly one owner | 18 | enforced |
| ASYNC-001 | Asynchronous submission delegates to the synchronous engine | 18 | enforced |
| ASYNC-002 | Every async handle reaches a terminal state | 18 | enforced |
| ASYNC-003 | The async queue and registry are bounded | 18 | enforced |
| DIAG-001 | Diagnostics and progress have no protocol effect | 19 | enforced |
| DIAG-002 | Privacy filtering runs before any sink invocation | 19 | enforced |
| TLS-BACKEND-001 | The default TLS backend fails closed and never fakes TLS | 20 | deferred |
| NET-BACKEND-001 | The default network backend isolates GNAT.Sockets and honours the transport contracts | 21 | enforced |
| REL-001 | The pure computational core is proved free of run-time errors | 21 | proven |
