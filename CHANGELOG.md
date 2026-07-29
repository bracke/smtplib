# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
