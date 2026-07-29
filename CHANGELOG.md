# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
