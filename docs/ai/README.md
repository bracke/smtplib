# AI-usable contracts for extending smtplib

Normative guidance for any agent (or human) extending `smtplib`. Language is
deliberate: **MUST**, **MUST NOT**, **MAY** carry their RFC 2119 force. When a
rule cites an invariant id, the authoritative statement is in
[`../architecture/invariants.smtplib`](../architecture/invariants.smtplib).

## Project contract

- The library MUST remain **headless and dependency-lean**: no dependency on the
  surrounding application stack (Web / Identity / Jobs / …). The core (`src/`)
  MUST NOT `with` anything from that stack. `tools/check_smtplib` enforces this.
- The two layers — message/MIME construction and SMTP transport — MUST stay
  strictly separated. The transport MUST NOT `with` `Smtplib.Messages` or
  `Smtplib.Mime`; the message layer MUST NOT `with` any session/transaction/
  network unit. They MAY meet only at the `Content_Source` interface and the
  `Serialization_Plan`.
- Operational failures MUST be reported as structured `Errors.Error` values
  inside result types, never as exceptions (invariant CORE-001). Exceptions are
  reserved for broken preconditions (programming errors).
- Every externally driven quantity MUST have a compile-time bound; no unbounded
  container MAY appear on any input-driven path (CORE-003).
- The foundation packages MUST stay Pure/Preelaborate and MUST hold no
  library-level mutable state (CORE-002).
- Public semantic `String` values MUST be UTF-8 unless documented ASCII; raw
  protocol/message content MUST use the octet abstractions (CORE-004).
- Docs describe **current state only**. You MUST NOT add "formerly / removed /
  superseded" narrative.

## Package contracts (what a new unit MUST honour)

- **Secrets** MUST live only in the limited `Internal.Secrets.Secret` (or types
  holding it privately). You MUST NOT add a `To_String`, image, equality, or raw
  accessor for a secret, and MUST NOT place a secret in any error, warning,
  context, argument, pool key, fingerprint, or diagnostic (AUTH-002, PROXY-001,
  DIAG-002).
- **Headers**: a semantic value MUST be validated to contain no CR/LF/NUL/control
  octet at construction; only the serializer MAY fold (HDR-001, HDR-002).
- **The wire**: any SMTP command operand MUST go through typed
  `Protocol.Commands` framing, which rejects CR/LF/NUL. The protocol state
  machine MUST reject an illegal transition **before any byte is written**
  (SMTP-001). You MUST NOT write a raw command string to a connection.
- **TLS**: a new `Tls_Backend` MUST fail closed (a non-`Handshake_Ok` status) if
  it cannot enforce a requested property; it MUST NOT proceed unverified
  (TLS-001). Verification MUST NOT become disable-able through the safe
  constructor.
- **Content sources**: a `Read` MUST report exactly one definite outcome and MUST
  NOT return endless successful zero-byte reads (SRC-002); capability
  declarations MUST be stable for the source's life (SRC-001).
- **Serialization** MUST be deterministic and MUST NOT read an ambient clock,
  pid, task id, filesystem order, or random state (SER-001). SMTP framing (dot
  transparency, `CRLF.CRLF`, BDAT chunking) MUST live only in the transport
  sinks, never in a MIME entity (SER-003).
- **Retry**: any change to retry eligibility MUST go through the pure
  `Submission.Classify_Retry`. The driver MUST NOT auto-retry after an unknown
  acceptance, a partial success, a permanent rejection, or a local error
  (SUBMIT-001, SUBMIT-003). The only override is the explicit duplicate-risk
  acknowledgement.
- **Diagnostics/progress**: emission MUST NOT affect protocol sequencing or the
  outcome (DIAG-001); redaction MUST run before any sink is called (DIAG-002); a
  sink exception MUST be contained and the sink disabled with a
  `Diagnostic_Callback_Disabled` warning. You MUST NOT run caller code on a path
  where a raise could change an outcome, except through the contained reporter.
- **Host I/O**: message-content file I/O MUST stay in `Smtplib.Spooling`,
  `Message_Sources.Files`, and `Serialization.Sinks.Files` only. A new unit MUST
  NOT open a socket or a file for message content outside these.
- **Unsafe capability**: a new deliberately-insecure feature MUST be a specific,
  named `Unsafe.Unsafe_Choice` that is opt-in, harvested into the configuration,
  and surfaced as a warning on the result (CFG-002). You MUST NOT add a broad
  "unsafe mode".

## Invariants

- Any release-critical property you add MUST get an entry in **both**
  `invariants.smtplib` (machine-readable) and `invariant-registry/mapping.md`
  (human index), with a stable `GROUP-NNN` id that is **never reused or
  renumbered**.
- The entry MUST name the enforcement mechanism and the AUnit test(s) that prove
  it, and set an honest `release-gate-status` (`planned` / `enforced` / `proven`).
- You MUST NOT weaken or delete an existing invariant to make a change pass;
  strengthen the design instead.

## Allowed workflows

- You MAY add a new injected backend (network, TLS, credential, random,
  diagnostic, progress, digest) by implementing the relevant limited interface in
  a caller/test unit — never by embedding a concrete backend in the core.
- You MAY add a new `Content_Source`, SASL `Sasl_Mechanism`, `Octet_Sink`, or
  spool `Digest_Sink` by implementing its interface and honouring its contract.
- You MAY extend the configuration with new policy, provided `Finalize` starts
  from the secure defaults and rejects any new contradiction as a distinct
  `Config_Fault` (CFG-001).
- You SHOULD write the failing test first, keyed to an invariant id, and drive
  everything through the scripted doubles so the test stays offline and
  deterministic.
- You MUST run `tools/check_smtplib --release` green before proposing a change.

## Prohibited approaches

- MUST NOT invoke external shell utilities (`openssl`, `sendmail`, `mail`,
  `curl`, `nc`, `socat`, `base64`, `mktemp`) in normal or release operation; the
  library and its tooling are Ada-only.
- MUST NOT infer TLS posture from a port number, derive an EHLO identity from
  reverse DNS, or make a protocol decision from a reply's human-readable text
  (SMTP-REPLY-INV-003).
- MUST NOT send credentials before the final post-TLS EHLO, or over a non-TLS
  transport without the explicit plaintext-auth permission (AUTH-001).
- MUST NOT fall back to plaintext after a failed STARTTLS (TLS-002).
- MUST NOT deduplicate or reorder envelope recipients, collapse per-recipient
  outcomes into a Boolean, or erase a recorded outcome (ENV-004, TXN-003).
- MUST NOT introduce hidden global mutable state, an unbounded container on an
  input path, or a native tasking construct outside `Pools` and `Async`.
- MUST NOT log, image, or otherwise surface a secret or (under the default
  privacy mode) message content.
