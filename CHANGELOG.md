# Changelog

All notable changes to this project are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
