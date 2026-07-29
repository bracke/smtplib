# Threat model

What `smtplib` protects, whom it trusts, the attacks it defends against, and —
stated honestly — the risks it cannot eliminate.

## Protected assets

- SMTP credentials and OAuth tokens
- TLS private keys / client-certificate material
- message content and attachments
- recipient addresses, sender identities, and message metadata
- TLS policy (verification posture, minimum version)
- result integrity (an outcome must not silently misreport)
- spool data (persisted message content)
- protocol synchronization (a session must never desynchronize unnoticed)

## Trust boundaries

Each of these is a boundary across which data or control crosses; `smtplib` sits
inside and treats the far side according to its role:

| Boundary | Trust posture |
|----------|---------------|
| Application / public API | Trusted to state intent; unsafe intent must be explicit and traceable. |
| Credential provider | Trusted to supply secrets on demand; secrets are borrowed, wiped, never retained. |
| Content source | Semi-trusted; raw serialized content is the caller's responsibility (traceable via `Trusted_Raw_Message`). |
| Resolver | Semi-trusted; results are bounded and never determine TLS posture. |
| Proxy | Untrusted transport intermediary; bounded negotiation, no credential leakage. |
| **TLS backend** | Trusted to be **honest** — must fail closed if it cannot enforce a requested property. |
| SMTP server | **Untrusted.** All server input is hostile until parsed within bounds. |
| Diagnostic / progress sink | Untrusted callee; may raise; contained. |
| Spool store | The host filesystem; see residual risks. |
| Async tasks | Internal; bounded, owned, no aliasing of caller data. |

## Attacks analysed

### Credential disclosure
Secrets live only in a limited, noncopyable `Secret` with no imaging, `To_String`,
equality, or raw accessor; wiped via `cryptolib` secure-wipe on reassignment,
clear, and finalize. No error, warning, pool key, fingerprint, or diagnostic
carries a secret octet (invariants AUTH-002, PROXY-001). See
[secret handling](secret-handling.md).

### Server impersonation
TLS peer **and** hostname verification are on by default and cannot be silently
disabled (TLS-001). The endpoint security mode is an explicit constructor
argument, never inferred from a port number.

### STARTTLS stripping
STARTTLS `Required` fails closed if the upgrade is not advertised or is refused.
A failed STARTTLS closes the connection with **no plaintext fallback** and marks
the session not reusable (TLS-002); a successful one discards pre-TLS
capabilities and re-EHLOs before any auth (TLS-003). A password mechanism is
refused unless TLS is active (AUTH-001), so credentials are never sent to a
downgraded connection.

### Header injection
Every semantic header value is validated at construction and can never contain a
bare CR, LF, NUL, or control octet; only the serializer folds headers (HDR-001,
HDR-002). Even the opaque-field escape hatch rejects CR/LF/NUL. Header injection
via a display name, subject, or custom field is structurally impossible.

### Command injection
Typed command framing (`Protocol.Commands`) is the only path to the wire and
rejects any operand carrying CR, LF, or NUL, and the protocol state machine
rejects illegal commands **before any byte is written** (SMTP-001).

### Server resource exhaustion (server → us)
The reply parser enforces line-length, line-count, and total-size bounds and
rejects over-limit input before any unbounded accumulation (SMTP-REPLY-INV-002).
Every externally driven quantity has a compile-time bound (CORE-003); no
unbounded container sits on any input-driven path.

### Caller resource exhaustion
Async queue and handle registry are fixed-capacity with backpressure (ASYNC-003);
the pool is bounded and fair (POOL-002); MIME trees, header sets, spool sizes,
and retry counts are all bounded.

### Duplicate delivery
Delivery confidence is keyed on the terminator boundary; an `Unknown` acceptance
is never auto-retried and never reclassified (TXN-004, SUBMIT-001); a partial
success is never retried wholesale (SUBMIT-003). The only override is the
explicit, traceable duplicate-risk acknowledgement. See
[retry and duplicate risk](../guides/retry-and-duplicate-risk.md).

### Temporary-file exposure
Spool files are created only in the configured directory, under an unpredictable
name, by a single atomic POSIX `open(2)` that both creates-new-or-fails
(`O_EXCL`, no TOCTOU window) and sets owner-only `0600` permissions in the same
syscall, and are unlinked deterministically on every path (SPOOL-001).
Bookkeeping stores no subject, address, credential, or full path. On POSIX (the
environment the host network backend targets) the permissions and atomic
exclusive-create are really enforced; a non-POSIX host supplies its own
secure-create primitive honouring the same contract — see
[temporary files](temporary-files.md).

### Content substitution
A finalized message is immutable with a stable identity; serialization is
deterministic and byte-stable; a sealed message replays captured bytes and never
re-derives (MSG/SER/SER-004). An optional integrity digest lets a file-backed
spool be verified against tampering. A raw (unvalidated) message is the caller's
responsibility and is marked `Trusted_Raw_Message`.

### Malicious / failing diagnostic sink
A sink that raises is caught in the `Reporting` firewall, disabled for the
operation, and recorded as a `Diagnostic_Callback_Disabled` warning; emission
never alters command sequencing or the outcome (DIAG-001). Redaction runs before
any sink is called (DIAG-002), so a hostile sink cannot harvest secrets or
message content under the default privacy mode.

### Concurrency misuse
A live connection has exactly one logical owner and is operated by one task at a
time (NET-001); a leased session belongs to exactly one owner (POOL-002); all
pool and async tasking is confined to protected objects with owned worker tasks
and a graceful shutdown barrier (no unsafe abort). Ownership of an async
submission transfers explicitly, with no aliasing of caller-stack data
(ASYNC-001).

## Residual risks (stated honestly)

- **V1 ships without a live TLS backend.** The stack has no TLS library yet, so
  the only backend in the box (`Smtplib.Backends.Default_Tls`) does **not**
  perform TLS: it fails closed with `Handshake_No_Backend`
  (`smtplib.tls.no-backend-available`), writes nothing, and reports every TLS
  property unsupported. Because of that honest capability report,
  `Configuration.Finalize` **rejects** any STARTTLS or implicit-TLS setup that
  relies only on this backend (`Tls_Backend_Cannot_Verify`) — an application can
  never send credentials or mail believing TLS is active when it is not. Real
  encrypted submission requires **supplying a concrete `Tls_Backend`**, a
  documented future adapter (see the [TLS guide](../guides/tls.md)). Until then,
  the TLS-001/002/003 protections are exercised only against the scripted test
  double, and no plaintext-fallback risk arises because no TLS session starts at
  all.
- **Copies outside our control cannot be erased.** `smtplib` wipes the secret
  storage it owns, but it **cannot guarantee erasure of every copy** the Ada
  runtime, the operating system (swap, core dumps, scheduler buffers), or an
  external library (the TLS or crypto backend, the network stack) may have made.
  A secret may persist in memory or on disk beyond the library's reach.
- **Spool permissions are POSIX-scoped.** The owner-only `0600` mode and the
  atomic exclusive-create are really enforced on POSIX via `open(2)`; a non-POSIX
  host would need its own secure-create primitive. As defence in depth, keep the
  spool directory on a private filesystem location.
- **File spooling persists message content to disk.** Enabling a file spool
  backend deliberately writes body and attachments to the filesystem.
- **Backend honesty is assumed.** Verification, minimum version, and channel
  binding are only as strong as the injected TLS backend's honest reporting; the
  library fails closed on any non-`Handshake_Ok` status but cannot audit a
  backend that lies about success.
- **The peer can still lose or bounce an accepted message.** Server acceptance
  is not delivery (see [delivery confidence](../concepts/delivery-confidence.md)).
- **DNS and proxy integrity** are outside the library's control; use `Proxy_Dns`
  and verified TLS to limit exposure.
