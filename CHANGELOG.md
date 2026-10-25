# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- A file another task of the program has open is read and written all the same: GNAT's default
  open form refuses a file the program already has open (`Use_Error: reopening shared file`);
  every Open and Create of a file now says `shared=no`.

### Changed

- **Blocked pool checkout and async wait now honour their deadline and
  cancellation WHILE blocked (`POOL-002`).** A `Smtplib.Pools` checkout queued in
  the FIFO waiter queue previously woke only on a returning lease or shutdown;
  it now waits on the grant barrier in bounded real-time slices (≤50 ms,
  matching the network backend's sliced timed waits), re-checking its
  cancellation token and deadline between slices and returning `Cancelled` /
  `Timed_Out` while removing itself cleanly from the queue (a grant that races in
  is honoured instead, so no reserved slot is stranded and no queue slot leaks).
  `Smtplib.Async` gains a `Wait (Handle, Timeout, Completed)` overload that
  honours a deadline via a timed wait on the terminal barrier, so a
  never-completing handle returns within the bound. The injected clock still
  governs idle-expiry / max-age; only the blocked-wait bound uses real time
  (POSIX real-time delays). New `POOL-DEADLINE-001`, `POOL-CANCEL-001`, and
  `ASYNC-WAIT-001` tests. Closes the previously documented blocked-checkout /
  async-wait deadline limitation.

### Security

- **Real POSIX secure spool-file creation (`SPOOL-001`).** File-backed spool
  files are now created by a single atomic `open(2)`
  (`O_WRONLY | O_CREAT | O_EXCL`, mode `0600`) in the isolated `Smtplib.Spooling`
  unit: the exclusive create-new-or-fail closes the former check-then-create
  (TOCTOU) window, and owner-only `0600` permissions are set in the same syscall
  (the file never exists with wider permissions). Enforced on POSIX — the
  environment the bundled host network backend targets; a non-POSIX host supplies
  its own secure-create primitive honouring the same contract. New
  `SPOOL-PERM-001` test asserts `st_mode & 0777 = 0600`; `SPOOL-FILE-001` now
  asserts the atomic-`O_EXCL` collision path (an `already-exists` error). This
  closes the previously documented best-effort spool-permissions / `O_EXCL`
  limitation.

### Added

- Phase 21d: the final release step — acceptance matrix, reproducible source
  manifest, golden-fixture tooling, and the consolidated release gate.
  - **V1 acceptance matrix** ([`docs/architecture/ACCEPTANCE.md`](docs/architecture/ACCEPTANCE.md))
    maps every one of the 65 registry invariants (CORE/ADDR/ENV/HDR/MIME/SRC/SER/
    NET/TLS/AUTH/SMTP/TXN/SUBMIT/CFG/POOL/ASYNC/DIAG/REL/TLS-BACKEND/NET-BACKEND)
    and every §64 acceptance item to its enforcement point, unit / integration /
    hostile / fuzz test IDs, GNATprove coverage, and gate status. It states the V1
    status honestly — **feature-complete EXCEPT the concrete TLS backend
    (`TLS-BACKEND-001`, deferred)** — and lists the best-effort spool
    permissions / `O_EXCL` and the blocked-checkout-deadline limitations as
    known, not passing.
  - **Reproducible source manifest** — `check_smtplib --manifest` /
    `--write-manifest` / `--verify-manifest` produce a deterministic
    [`docs/release/MANIFEST.sha256`](docs/release/MANIFEST.sha256): every tracked
    source file with its `cryptolib` SHA-256, sorted by path, no timestamps or
    absolute paths (run twice → byte-identical).
  - **Golden-fixture tooling** — the byte-exact serializer golden outputs
    (`tests/fixtures/mime/*.eml`) are guarded by
    [`tests/fixtures/golden.sha256`](smtplib_tests/tests/fixtures/golden.sha256).
    `--verify-golden` (run inside `--release`) fails on any drift;
    `--propose-golden-update` writes a proposed manifest + diff;
    `--accept-golden-update` is the explicit promotion — a golden is **never**
    silently auto-regenerated.
  - **Fixture provenance completeness** — every `tests/fixtures/` subdirectory
    now carries a provenance/license note, plus a
    [corpus index](smtplib_tests/tests/fixtures/README.md).
  - **Registry consistency** — the gate now cross-checks every test ID referenced
    by the registry against the actual test sources: a **stale reference fails
    the gate**, and every `enforced` / `deferred` invariant must be covered by at
    least one existing test. This found and fixed a stale `SPOOL-FAIL-001`
    reference in `SPOOL-001` (corrected to `SPOOL-POLICY-001`, the real test for
    the "spooling disabled unless permitted" clause) and a missing entry
    separator in `invariants.smtplib`.
  - The `check_smtplib` tool gained a `cryptolib` dependency (hashing) and the
    `--manifest` / `--write-manifest` / `--verify-manifest` / `--verify-golden` /
    `--propose-golden-update` / `--accept-golden-update` modes; it remains
    Ada-only and invokes no shell/crypto CLI. Two obsolescent `()` array
    aggregates in `Smtplib.Internal.Codecs.Base64` were modernized to `[]` so the
    whole workspace builds warning-free; the proof gate is unaffected (515/0/0).
- Phase 21c: the GNATprove proof gate. A proof-only project `spark_smtplib.gpr`
  (with `gnat.adc` and one SPARK stub under `spark_stubs/` for
  `Smtplib.Protocol.Commands`, whose real spec drags in the address/network
  closure — the state machine needs only its `Verb` enumeration) drives
  GNATprove over the `SPARK_Mode => On` computational units and discharges
  **515 checks proved, 0 unproved, 0 justified** at `--level=2` (Absence of
  Run-Time Errors plus the analysed subprograms' own `Pre`/`Post` contracts).
  Covered: the base64 and quoted-printable codecs, the reply
  classification / enhanced-status / digit scanners (`Protocol_Replies`), the
  EHLO capability keyword matcher (`Capabilities`), the DATA per-octet
  dot-transparency core (`Protocol.Data.Transform_Byte`), and the SMTP
  state-machine central transition validator (`Protocol.State_Machine.Evaluate`).
  The proof added tight bounded-buffer length preconditions to the codec size
  arithmetic (the exact/upper-bound size functions genuinely overflow only for
  multi-gigabyte single-call inputs; the streaming API is the path for large
  content), loop invariants/variants, and OUT-initialization contracts — no
  logic defect was found and byte output is unchanged. The quoted-printable
  one-shot `Encode` proves AoRTE but its `Longest_Line <= Max_Line` functional
  postcondition (full line-length accounting) is out of reach at this level and
  was removed rather than left silently unproved; that property stays covered by
  `MIME-QP-004/005` and the fuzz line-limit property. The gate is opt-in via
  `check_smtplib --prove` and is deliberately not part of `--release`, so the
  ordinary build never requires the SPARK toolchain. Registered as invariant
  `REL-001` (proof: proven).
- Phase 21b: the adversarial test suites — a hostile-server suite (`HOSTILE-*`),
  a fault-injection harness (`FAULT-*`), and a deterministic, seeded mutation
  fuzzer (`FUZZ-*`), all in the test crate. The hostile suite drives the full
  session/transaction/auth stack against a scripted server exhibiting each
  hostile behaviour (incomplete greeting, over-long multiline, oversized
  capabilities, a bounded auth-challenge loop and over-size challenge, slow
  clock-driven I/O, close after the DATA terminator and after `BDAT LAST`,
  invalid-UTF-8 reply text, inconsistent codes, plaintext past the STARTTLS
  boundary, unsolicited replies, and a reply flood), asserting bounded loops and
  allocation, no exception escape, no leaked session/spool/secret, a stable
  outcome, and close-on-uncertainty. The fault harness injects
  read/write/partial-write, content-source, octet-sink, cancellation, and
  deadline faults at each reachable phase and asserts structured handling with
  resource cleanup. The fuzzer mutates a recorded seed corpus
  (`smtplib_tests/tests/fixtures/hostile/fuzz_seeds.md`) against every parser
  target — reply, capability, enhanced-status, address, header value, MIME
  media-type/parameter + RFC 2231, xtext, base64, quoted-printable, and the
  proxy CONNECT/SOCKS5 reply parsers — proving each never raises, over-reads, or
  fails to terminate, with a minimization helper for reproducers. The fuzzer
  found no library defect. The scripted server double gained a `Then_Close`
  option on `On_Bdat` to model final-reply loss on the chunking path.
- Phase 21a: the default network backend over `GNAT.Sockets`.
  `Smtplib.Backends.Default_Network` supplies concrete implementations of the
  backend-neutral resolver, connector, and connection interfaces, with all
  raw-socket code confined to it and its private helper
  `Smtplib.Internal.Network`. The resolver turns a name into a bounded,
  family-ordered address list (A and AAAA via `getaddrinfo`, never reverse DNS),
  capped by the smaller of its list ceiling and `Max_Dns_Results`. The connector
  uses a **non-blocking connect followed by a slice-bounded writability poll**
  (`Check_Selector`), so a connect is interruptible by the operation deadline and
  cancellation token rather than blocking indefinitely; `Read` and `Write_All`
  likewise wait in bounded `SO_RCVTIMEO`/`SO_SNDTIMEO` slices, re-checking
  cancellation and the deadline between them. The three connection contracts hold
  by construction: `Read` always reports a definite status and never returns zero
  octets as success; `Write_All` **either writes the whole slice or returns the
  exact octet count transferred**; `Close` is **idempotent**. The capability
  query is honest — IPv4, IPv6, and interruptible connect/read/write are
  supported, interruptible resolution is **not** (`getaddrinfo` has no timeout
  hook), and TLS/random are not this backend's concern. The backend keeps no
  process-global socket state (`GNAT.Sockets` self-initializes in this runtime).
  The `check_smtplib` boundary audit is extended to permit `with GNAT.Sockets`
  **only** in these two units, mirroring the file-source/spool `Ada.Directories`
  exemptions; every other `src/` unit still forbids it. Registry entry
  `NET-BACKEND-001` records the isolation and the transport contracts. 5 new
  AUnit tests (`NET-BACKEND-001..005`) run against a real `127.0.0.1` loopback
  listener on an ephemeral port: a full-slice `Write_All` + `Read` round-trip,
  idempotent `Close`, a structured (non-exception) failure for a refused connect,
  a bounded loopback resolution of `localhost`, and the honest capability report.

- Phase 20: the default TLS backend as an honest, deferred seam. The stack has
  no TLS library, so `Smtplib.Backends.Default_Tls.Unavailable_Tls_Backend` is a
  deliberate placeholder, not a TLS implementation: it performs no cryptography,
  opens no channel, and writes no octet. Its `Establish` always fails closed with
  the new `Handshake_No_Backend` status (surfaced as the structured error
  `smtplib.tls.no-backend-available`, TLS domain / TLS phase / kind Unavailable),
  never pretending a handshake succeeded, and its capability query honestly
  reports every TLS property unsupported. Because that report is honest,
  `Configuration.Finalize`'s backend-honesty check rejects any STARTTLS or
  implicit-TLS configuration that relies only on this backend
  (`Tls_Backend_Cannot_Verify`), so an application can never send credentials or
  mail believing TLS is active when it is not. A live TLS backend is a documented
  **future adapter** — a separate `Tls_Backend` provider injected via
  `Configuration.Make_Runtime`, isolated the same way the host/network and
  crypto/random backends are; until it lands, implicit-TLS and STARTTLS
  submission cannot complete and SCRAM-SHA-256-PLUS's live channel binding (built
  and vector-tested in Phase 14) awaits it. Everything else — the full protocol,
  message, MIME, serialization, session, transaction, auth, configuration,
  pooling, and diagnostics stack — is complete and tested against scripted
  doubles. Registry entry `TLS-BACKEND-001` records this with the new `deferred`
  status: "the default TLS backend does not perform TLS; it fails closed, and
  config validation rejects TLS-required setups that rely on it." 3 new AUnit
  tests (`TLS-BACKEND-001..003`) prove the fail-closed `Establish` (writes
  nothing), the unsupported capability report, and the finalize-time rejection.

- Phase 19: diagnostics + progress wiring, the required examples, and the full
  documentation set. `Smtplib.Reporting` -- the emission channel that finally
  wires the Phase-1 diagnostic value types and redaction filter to caller sinks.
  A `Reporter` (limited, single-owner) is built by the submission over the sinks
  the configuration carries (`Make_Runtime` gains `Diagnostics` and `Progress`
  parameters) and threaded down the call chain through the operation context
  (`Clocks.With_Reporter`), so the session engine, transaction driver, and retry
  driver all emit into one contained channel. Each diagnostic event is redacted
  for the configured privacy mode BEFORE any sink sees it (invariant DIAG-002:
  under the default Metadata_Minimal no secret, body, full address, subject,
  filename, or path reaches a sink); a sink that raises is caught, disabled for
  the operation, and recorded as a `Diagnostic_Callback_Disabled` warning,
  never altering command sequencing or the submission outcome (invariant
  DIAG-001). Progress is separate (`Extensions.Progress_Sink` /
  `Progress_Update`: phase, bytes serialized/transmitted, known total,
  recipients processed, attempt), also privacy-safe and exception-contained.
  Emission is placed at the orchestration points -- session-open lifecycle
  (resolution/connect/proxy/TLS/greeting/EHLO/auth/ready + failures) in
  `Smtplib.Sessions`, and transaction/retry/progress in `Smtplib.Submission` --
  carrying only non-sensitive metadata (phases, reply codes, message keys,
  counts, outcome names). 20 required end-to-end examples plus a clearly
  separated unsafe demo in `smtplib_examples/`, and the full documentation set
  under `docs/`. Invariants DIAG-001 and DIAG-002 registered and enforced; 5 new
  AUnit tests (`DIAG-*`, `PROG-*`) drive the lifecycle emission, the
  privacy-before-sink guarantee, and diagnostic + progress sink-exception
  containment over the scripted server.
- Phase 18: connection pooling and asynchronous submission -- the only phase
  using native Ada tasking, mirroring the sibling `jobs_runtime` pool patterns
  (a protected control object, bounded owned worker tasks, cooperative
  cancellation, a graceful shutdown barrier, no unsafe abort). `Smtplib.Pools` --
  a bounded pool of reusable SMTP sessions guarded by one protected object:
  exclusive leases (a pooled session is handed to exactly one owner at a time,
  never two tasks; POOL-002), a non-secret pool key over every security- and
  protocol-relevant connection property, checkout with a deadline / cancellation
  and fair FIFO waiting when at total-or-per-key capacity, idle-expiry and
  max-age retirement against an injected monotonic clock, and deterministic
  shutdown (closes idle sessions, refuses new checkouts, releases waiters, waits
  on a barrier for outstanding leases). Only verified-reusable sessions enter the
  idle set; a returned desynchronized session is closed, never re-idled
  (POOL-001). Sessions are opened and closed outside the protected object.
  `Smtplib.Async` -- a bounded executor of owned worker tasks that wraps the
  synchronous `Submission.Submit` (no second engine; ASYNC-001). `Submit_Async`
  takes a caller-detached, heap-owned `Spooling.Sealed_Message` (ownership
  transfers; no aliasing of caller-stack data) plus an explicit envelope and the
  configuration, and returns a handle with `Status` / `Is_Complete` / `Wait` /
  `Result` / `Cancel` / `Release`. Every handle reaches a terminal state under
  success, failure, cancellation, shutdown, and a contained worker-side exception
  (ASYNC-002); the submission queue and handle registry are bounded, reporting
  backpressure rather than growing (ASYNC-003). Invariants POOL-001, POOL-002,
  ASYNC-001, ASYNC-002, ASYNC-003 registered and enforced; 16 new AUnit tests
  (`POOL-*`, `ASYNC-*`) drive concurrency with explicit protected synchronization
  and a manual clock -- never sleeps.
- Phase 17: configuration, submission, retry policy, unsafe API, and the default
  random backend. `Smtplib.Configuration` -- the one canonical immutable
  `Client_Configuration` composed through a validated builder (endpoint, TLS +
  STARTTLS policy, proxy, authentication, protocol policy, phase timeouts,
  resource limits, transaction policy, retry policy, diagnostics privacy,
  session reuse, optional pool, optional spool, and the runtime/backends bundle).
  Finalization performs NO network activity: it validates local syntax, checks
  that configured trust / client-certificate / spool paths exist, checks backend
  honesty (the declared capabilities must satisfy the requested TLS security),
  and rejects the section-42 policy contradictions -- each a distinct structured
  fault (STARTTLS-required with implicit TLS, missing TLS settings for implicit
  TLS, authentication over a non-TLS transport without an explicit permission,
  verification-off without the unsafe choice, Require_Bdat with chunking
  disabled, BINARYMIME with BDAT prohibited, SMTPUTF8 required under HELO-only,
  DSN required with an omit policy, a retry limit above the resource limit,
  retry-of-nonrepeatable or exact-size without a permitted spool, a pool without
  reuse, a non-shareable provider in a shared pool, an unsupported required
  revocation). Secure convenience constructors apply the section-4 defaults:
  `Starttls_Submission` (port 587, STARTTLS required, verify on, min TLS 1.2,
  system trust), `Implicit_Tls_Submission` (port 465), and
  `Unauthenticated_Relay` (which requires an explicit relay acknowledgement).
  Any unsafe choice recorded anywhere (TLS-without-verification, plaintext-auth
  permission, proxy Basic-over-cleartext, trusted-raw-message, duplicate-risk
  retry) is harvested into the configuration and surfaced as a warning (CFG-001,
  CFG-002). A bounded `Retry_Policy` with a caller-driven backoff schedule (not a
  durable scheduler).
- `Smtplib.Submission` -- the top-level send API. Five entry shapes (explicit
  session, one-shot raw source, typed message deriving the envelope, typed
  message with an explicit envelope, and a raw source with an explicit envelope),
  each returning a `Submission_Result` -- never a bare Boolean -- carrying the
  overall outcome, delivery confidence, envelope used, per-recipient results,
  boundary reached, the complete attempt history (SUBMIT-004), warnings, the
  structured error, session reusability, and the surfaced unsafe choices. The
  SAFETY-CRITICAL retry driver (`Classify_Retry`, a pure reviewable function)
  automatically retries ONLY a definite transient non-acceptance, only with a
  repeatable/sealed source, a stable message identity, no already-accepted
  recipient, within the attempt limit, and not cancelled; it NEVER retries after
  an unknown acceptance, a partial success, a permanent rejection, or an invalid
  local preparation (SUBMIT-001, SUBMIT-003). The one explicit, traceable
  override is a duplicate-risk acknowledgement, and only for the unknown case.
- `Smtplib.Unsafe` grows the specific opt-in acknowledgement tokens
  (`Duplicate_Risk_Retry`, `Plaintext_Auth_Permission`,
  `Trusted_Raw_Message_Assertion`), each defaulting to not-acknowledged and each
  carrying the unsafe choices it enables. The Phase-13 proxy Basic-over-cleartext
  opt-in is consolidated as the new `Proxy_Basic_Over_Cleartext` unsafe choice,
  replacing the local boolean and threading it through `Smtplib.Proxies`.
- `Smtplib.Backends` and `Smtplib.Backends.Default_Random` -- the runtime backend
  namespace with a queryable capability declaration, and the first concrete
  backend: an OS-CSPRNG random source over cryptolib's `OS_Random` that reports
  secure random available and fails closed (never fabricates weak bytes).
- Tests: a new AUnit suite (`CFG-*`, `SUBMIT-*`, `RETRY-*`, `UNSAFE-*`, `DR-*`)
  covering the retry-eligibility decision in isolation, each convenience
  constructor's secure defaults, each configuration contradiction, end-to-end
  submission via the scripted server (success, transient-then-retry, unknown not
  retried, unknown retried with the ack, partial not retried, permanent not
  retried, single-use not retried, attempt-limit, typed-message), the unsafe
  tokens and proxy consolidation, and the default random backend.

- Phase 16: SMTP transaction engine. `Smtplib.Transactions` -- the
  message-transfer half of SMTP over an open, ready session, split into a pure
  preparation pass and a session-driving execution. `Prepare` deterministically
  computes, against one capability generation, one immutable envelope, one
  serialization plan, and one policy -- issuing NO SMTP command and opening NO
  content source -- the SMTPUTF8 / 8BITMIME / BINARYMIME(+CHUNKING => BDAT)
  needs, the DSN parameters, REQUIRETLS, the SIZE announcement (rejected when it
  exceeds an advertised SIZE limit), DATA vs BDAT, retry eligibility, whether
  PIPELINING is available, and the typed per-recipient parameter plan; the
  prepared transaction is bound to the capability generation, so a later STARTTLS
  invalidates it and `Execute` rejects it before any wire write. MAIL FROM and
  RCPT TO parameters are typed only (SIZE, BODY, SMTPUTF8, RET/ENVID, NOTIFY/
  ORCPT, REQUIRETLS, and centrally validated typed extension parameters) -- never
  raw caller strings. `Execute` batches MAIL + RCPT under PIPELINING within the
  pipelined command/byte limits and maps replies back to an ordered command
  ledger positionally and deterministically (SMTP-002), preserving every earlier
  outcome when the peer stops replying mid-batch. It produces one result per
  recipient in envelope order (Accepted / Temp_Rejected / Perm_Rejected /
  Not_Attempted / Unknown, with reply code and enhanced status), never a Boolean
  (TXN-003), sends content only per the recipient policy (Send_To_Accepted or
  Require_All) and never when no recipient was accepted (TXN-001, TXN-002), and
  drives the Phase-6 DATA transformer (dot-stuffing + `CRLF.CRLF`) and BDAT
  chunk framing (`BDAT n LAST`). Delivery confidence is tracked independently on
  the terminator boundary (TXN-004): a failure before the terminator is fully
  written is definitely Not_Accepted (retry-safe), a failure after it but before
  a positive final reply is Unknown -- never upgraded to Accepted nor downgraded
  to Not_Accepted -- and a complete positive final reply is Accepted. Invariants
  SMTP-002, TXN-001, TXN-002, TXN-003, and TXN-004 registered (TXN-005 now also
  enforced by the engine's preparation); test IDs `SMTP-PREP-*`, `SMTP-PIPE-*`,
  `RCPT-*`, `SMTP-DATA-*`, `BDAT-*`, and `SUBMIT-UNKNOWN-*` driven through the
  Phase-5 scripted server.
- Phase 15: SMTP session engine. `Smtplib.Sessions` -- the exclusive-owner,
  limited `Session` value that drives the `Protocol.State_Machine` over a live
  `Network.Connection`, wiring together every earlier layer through its injected
  seams (resolver, connector and the address-racing driver, TLS backend and the
  STARTTLS orchestration, proxies, the reply parser and capability parser, and
  the authentication engine); it adds no new transport or cryptography. `Open`
  runs the ordered sequence -- local validation, DNS resolution, bounded address
  racing, proxy negotiation, implicit TLS, greeting, EHLO, STARTTLS, post-TLS
  EHLO, optional automatic authentication, ready -- with a phase-specific timeout
  and a cancellation check at each step, returning a phase-attributed
  `Open_Result` (which phase failed, the structured error, warnings) and a
  connection-attempt history. The EHLO identity is the typed, caller-supplied
  value (no reverse-DNS hostname leak); the opt-in HELO fallback disables
  extension features and emits a warning, and is refused outright when it would
  weaken a TLS-required or auth-required configuration. Automatic authentication
  runs ONLY after the final post-TLS EHLO (SMTP-OPEN-001), the state machine
  rejecting AUTH from any earlier state before any wire write. In-session
  operations `Reset` (RSET), `Noop` (NOOP), and `Quit` (QUIT + close) drive the
  machine and read their replies. The safety-critical reuse classifier
  `Classify` returns `Reusable`, `Reusable_After_Reset`, `Must_Reconnect`, or
  `Closed`, and NEVER returns `Reusable` for a session whose position could have
  diverged from the peer's -- a malformed reply, an unexpected sequence, a TLS
  failure, connection loss, an uncertain timeout, a content-transfer
  cancellation, a server 421, an unknown acceptance, or an outstanding reply all
  force `Must_Reconnect` (SMTP-REUSE-001). Invariants SMTP-OPEN-001 and
  SMTP-REUSE-001 registered; test IDs `SMTP-OPEN-*`, `SMTP-STATE-*`,
  `SMTP-REUSE-*` driven through the scripted server and the TLS double.
- Phase 14: SASL authentication. `Smtplib.Authentication` -- typed mechanism
  names and static sets, per-mechanism declarations (minimum TLS requirement,
  reusable-secret exposure, channel-binding support, mutual-auth, initial-
  response support, and challenge/response bounds from `Resource_Limits`),
  on-demand `Credential_Provider` invoked per exchange (credentials are never
  retained), a mechanism-selection policy (strongest / first-preferred /
  require-one / OAuth-only / password-only / none, with intersection against the
  server-advertised set and NO auto-downgrade to a weaker password mechanism
  after a rejection), and the authentication engine that owns the whole SMTP
  AUTH framing and base64 wrapping. The mechanisms (`Smtplib.Authentication.
  Mechanisms`) are pure state machines that never touch the network (AUTH-003):
  PLAIN, LOGIN, SCRAM-SHA-256 and SCRAM-SHA-256-PLUS (RFC 5802/7677, with
  constant-time server-signature verification and channel binding), XOAUTH2,
  OAUTHBEARER (RFC 7628), and the legacy opt-in CRAM-MD5. Secrets live only in a
  limited, non-copyable, wiped `Smtplib.Internal.Secrets.Secret` with no imaging
  or string-extraction API (AUTH-002); password mechanisms are refused with no
  wire write unless TLS is active (AUTH-001). All cryptography is delegated to
  the new runtime dependency `cryptolib` (SHA-256, HMAC-SHA-256, PBKDF2/Hi as
  SCRAM's `Hi`, MD5 for HMAC-MD5, constant-time compare, secure wipe); no
  primitive is implemented ad hoc. Invariants AUTH-001, AUTH-002, AUTH-003
  registered; test IDs `AUTH-*` with published vectors (RFC 7677 SCRAM proof and
  server signature, RFC 2195 CRAM-MD5, exact PLAIN/LOGIN/XOAUTH2/OAUTHBEARER
  bytes) and engine tests driven through the scripted server. Live SCRAM-SHA-256-
  PLUS with real channel binding from a concrete TLS backend is parked to
  Phase 20; the mechanism is complete and vector-tested now.
- Phase 11: serialization planning, the streaming serializer, and octet sinks.
  `Smtplib.Serialization` -- a two-step, fully deterministic path from a
  finalized message to on-wire octets. `Plan` computes -- BEFORE MAIL FROM and
  without ever opening a content source -- every serialization decision: the
  profile (`Strict_Traditional`, `Modern_Compatible` (default), `Native_Utf8`,
  `Preserve_Preencoded`), per-header folding / encoded-word use, per-parameter
  RFC 2231 extended encoding, the body transport requirement (7bit/8bit/binary),
  the SMTPUTF8 requirement, the source-repeatability summary, the serialized
  `Size_Estimate` (Exact when every source is exact-size and every encoding is
  size-deterministic -- base64 and verbatim bodies -- else an upper bound with an
  `Exact_Size_Unavailable` warning, since a quoted-printable body's length
  depends on unread content), accumulated warnings, transformation restrictions,
  per-entity path diagnostics, and a stable 64-bit plan fingerprint. `Serialize`
  streams the bare RFC 5322 / MIME message to an octet sink -- folded headers,
  the frozen MIME boundaries in node order, preamble/epilogue, and each leaf's
  transfer-encoded content read on the fly -- maintains canonical CRLF, counts
  the produced octets and verifies them against the plan's exact size (SER-002),
  honours cancellation/deadlines, closes every content source it opens even on
  early failure, reports the failing entity path, and never mutates the plan.
  `Smtplib.Serialization.Sinks` provides composable built-in sinks (counting,
  null, bounded-memory, Ada-stream, hashing-observer, and the SMTP DATA and BDAT
  adapters) plus `Smtplib.Serialization.Sinks.Files` (host file I/O isolated like
  the file content source). CRITICAL layering (SER-003): the serializer applies
  NO SMTP dot-transparency and NO CRLF.CRLF terminator -- those are added only by
  the DATA / BDAT adapter sinks at the transport boundary. Invariants SER-001
  (deterministic, byte-stable + fingerprint), SER-002 (exact size verified), and
  SER-003 (framing separation, extended to the serializer) registered; test IDs
  `SER-*` with byte-exact fixtures under `smtplib_tests/tests/fixtures/mime/`.
- Phase 10: message builder, immutable message, and envelope derivation.
  `Smtplib.Messages` -- a MUTABLE builder with dedicated typed setters per known
  RFC 5322 field (Set_From/Set_Sender/Add_To/Add_Cc/Add_Bcc/Set_Subject/
  Set_Reply_To/Set_Date/Set_Message_Id/Set_In_Reply_To/Set_References/
  Set_Mime_Version/Set_Mime_Root, plus safe custom fields), never a generic
  standard-field inserter -- that FINALIZES into an immutable, limited
  `Finalized_Message` (a frozen `Header_Set` + `Mime_Tree`). Finalize validates
  (From present, Sender required when From has multiple mailboxes, Date and
  Message-ID present-or-generated, MIME root present and valid, singleton
  multiplicity and header limits re-asserted, Bcc policy) and FREEZES the Date,
  the Message-ID, and every MIME multipart boundary ONCE from three injected,
  statically linked providers (a clock, a Message-ID generator, and a boundary
  provider) so a retry re-serializes byte-identical values -- the core reads no
  ambient clock, pid, or random. The Bcc header is omitted by default while the
  Bcc recipients are retained as semantic envelope data (an explicit policy can
  include the header). `Derive_Envelope` is a separate explicit operation:
  reverse path = Sender-else-first-From, recipients = To + Cc + semantic Bcc in
  order with duplicates preserved and an empty result rejected; deriving twice
  yields the same envelope with the same stable recipient identifiers. The
  finalized message is a limited value filled through an out parameter and read
  by reference (no giant by-value returns). Invariants MIME-003 and SUBMIT-002
  (seed) registered; test IDs `MSG-*`, `BCC-*`, `DERIVE-*`.
- Phase 9: MIME model. `Smtplib.Mime` -- an immutable, bounded, acyclic MIME
  entity tree stored as a flat node arena where a leaf's content is a REFERENCE
  to a `Message_Sources.Content_Source`, never inlined, so the tree stays a small
  metadata value. Three entity shapes (discrete, multipart, encapsulated
  message/rfc822 or message/global); structured case-insensitive media types with
  deterministic-order parameters and built-in constructors (text/plain, text/html,
  application/octet-stream, message/rfc822, message/global, multipart/{mixed,
  alternative,related,digest,parallel}); RFC 2231 parameter policy (semantic UTF-8
  value, optional language, ASCII fallback, extended-encoding and continuation
  planning); content disposition with a presentation-only filename (path
  separators rejected) plus optional size and creation/modification dates;
  content-transfer-encoding to transport-requirement mapping
  (7bit/quoted-printable/base64 -> Seven_Bit, 8bit -> Eight_Bit, binary -> Binary
  = BINARYMIME + CHUNKING + BDAT), the tree requirement being the max over its
  parts; SMTPUTF8 detection over non-ASCII parameters; preserved multipart child
  order (serialization order), multipart/alternative least-to-most-rich contract,
  multipart/related start/type root selection; and enforced structural limits
  (depth, total parts, children, attachments, parameters). Boundaries are deferred
  to a later planning phase. Invariants MIME-001, MIME-002, and TXN-005 (seed)
  registered; test IDs `MIME-*`.
- Phase 4: SMTP reply model and EHLO capability model. `Smtplib.Protocol_Replies`
  -- immutable bounded reply values (three-digit code, class, multiline text with
  preserved octets, optional RFC 3463 enhanced status) and a streaming,
  hostile-input-aware reply parser with a bounded carry state: incremental Feed
  with exact bytes-consumed, one complete reply at a time (next-reply bytes left
  unconsumed), Strict/Compatible multiline handling, and structured rejection of
  over-limit, malformed, and truncated input before unbounded accumulation.
  `Smtplib.Capabilities` -- immutable EHLO capability snapshots: known keyword set
  (SIZE/8BITMIME/SMTPUTF8/PIPELINING/ENHANCEDSTATUSCODES/STARTTLS/AUTH/DSN/
  CHUNKING/BINARYMIME/REQUIRETLS plus recognized-but-inert HELP/VRFY/EXPN/ETRN)
  with typed SIZE and AUTH parameters, preserved unknown lines, ASCII
  case-insensitive tokens, order preservation, duplicate rules, pre/post-TLS
  status, and a session-local generation number with a pure post-STARTTLS
  discard/new-generation transition. Invariants SMTP-REPLY-INV-001..003 and
  CAP-INV-001..002 registered; test IDs `SMTP-REPLY-*`, `SMTP-ENH-*`, `CAP-*`,
  `CAP-DUP-*`; SMTP reply fuzz-corpus seeds under `tests/fixtures/smtp/`.
- Phase 3: byte-exact content-transfer codecs under the internal hierarchy
  `Smtplib.Internal.Codecs`. `Base64` (RFC 4648) with one-shot and streaming
  carry-state encode/decode, exact output-size calculation, and validated
  decoding with an optional MIME-lenient whitespace mode. `Quoted_Printable`
  (RFC 2045) with soft-line-break line accounting (no line exceeds 76),
  trailing-whitespace encoding, text/binary modes, and streaming carry state.
  `Encoded_Words` (RFC 2047) with deterministic Q/B selection and legal
  splitting that never divides a multibyte UTF-8 character. `Folding` (RFC 5322)
  grammar-aware deterministic header folding that fails rather than emit an
  illegal fold. Invariants SER-003 (seed), MIME-004, and MIME-005 registered;
  test IDs `MIME-B64-*`, `MIME-QP-*`, `MIME-EW-*`, `MIME-FOLD-*`.
- Phase 1: foundational layer. Root `Smtplib` distinct scalar domains (octets,
  counts, sizes, port, delivery confidence, session reusability, source
  repeatability, size estimates). `Smtplib.Text` bounded strings;
  `Smtplib.Errors` immutable structured errors with bounded arguments and a
  depth-capped causal chain; `Smtplib.Results` named per-operation results (a
  generic `Operation_Result`) and the bounded warning model; `Smtplib.Limits`
  validated `Resource_Limits` with conservative, normal, and high-volume
  profiles; `Smtplib.Diagnostics` event types, privacy modes, and a pure
  redaction filter; `Smtplib.Extensions` static extension interfaces; and
  `Smtplib.Unsafe` traceable-choice vocabulary. Invariants CORE-001..004
  registered; `check_smtplib` now parses and validates the invariant registry.
- Phase 0: repository scaffolding. Root library crate `smtplib`, test crate
  `smtplib_tests` (AUnit), examples crate `smtplib_examples`, and the Ada
  release-gate tool `tools/check_smtplib` with a required-surface audit and a
  dependency-boundary audit. Documentation and invariant-registry skeletons.
