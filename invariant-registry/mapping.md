# Invariant registry -- smtplib

Human-facing index of every release-critical invariant in `smtplib`. It mirrors
the machine-readable registry at
[`docs/architecture/invariants.smtplib`](../docs/architecture/invariants.smtplib),
which carries the full per-entry detail (statement, packages, enforcement,
tests, proof, security relevance).

**Status values:** `planned` (not yet enforced), `enforced` (code + a green unit
test), `proven` (also covered by proof or a durable/adapter conformance test).

**Groups:** `CORE-*`, `ADDR-*`, `HDR-*`, `MIME-*`, `MSG-*`, `SMTP-*`, `AUTH-*`,
`TLS-*`, `PROXY-*`, `DIAG-*`.

| ID | Title | Phase | Status |
|----|-------|-------|--------|
| CORE-001 | Errors are values, not exceptions | 1 | enforced |
| CORE-002 | No hidden global mutable state | 1 | planned |
| CORE-003 | External processing is bounded | 1 | enforced |
| CORE-004 | Public semantic text is UTF-8 | 1 | planned |
