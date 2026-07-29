# Release

The release process, the release gates, and reproducibility.

## Release status

`smtplib` is **feature-complete for its V1 scope, except the concrete TLS
backend, which is a documented deferred seam** (registry entry
[`TLS-BACKEND-001`](../architecture/invariants.smtplib), status `deferred`). The
stack has no TLS library yet, so **V1 ships without a live TLS backend**: the
bundled default (`Smtplib.Backends.Default_Tls`) does not perform TLS — it fails
closed, and `Configuration.Finalize` rejects any TLS-required setup that relies
on it. Real encrypted submission requires supplying a concrete `Tls_Backend`, a
future adapter. Everything else — the full protocol, message, auth,
configuration, pooling, and diagnostics stack — is complete and tested. Its
public release is otherwise **deferred**: it is one library in a larger Ada stack
and ships when that stack does. `Library_Version` is `0.1.0-dev`. This section
describes the discipline the release will follow, not a shipped tag.

## Release process

1. Land the change with its tests and, where it introduces a release-critical
   property, its invariant-registry entry (both the machine-readable
   [`invariants.smtplib`](../architecture/invariants.smtplib) and the human
   [`mapping.md`](../../invariant-registry/mapping.md)).
2. Update [`CHANGELOG.md`](../../CHANGELOG.md) — current state only, no historical
   "formerly/removed" narrative.
3. Keep the version consistent across `alire.toml`, `Smtplib.Library_Version`,
   and the changelog.
4. Run the release gate green on a clean working tree.

## Release gates

The release gate is `tools/check_smtplib`, written entirely in Ada (it invokes no
shell utilities such as `openssl`, `sendmail`, `curl`, `nc`, or `base64`).

**Default run** — `./bin/check_smtplib`:

- **required-surface check** — the required files and directories are present,
  including the acceptance matrix and the golden + source manifests;
- **dependency-boundary audit** — the core (`src/`) never reaches up into the
  application stack, and general core sources never leak a host/backend transport
  concern (sockets / a concrete TLS library / the filesystem) outside the
  exempted spool, file-source, and file-sink units;
- **fixture-provenance audit** — every subdirectory of `tests/fixtures/` carries
  a provenance/license note (`README.md`), and the corpus index is present;
- **invariant-registry consistency** — every entry in `invariants.smtplib` is
  well-formed *and* every referenced test ID actually exists in
  `smtplib_tests/src` (a **stale reference fails the gate**), *and* every
  `enforced` / `deferred` invariant is covered by at least one existing test.

**Release run** — `./bin/check_smtplib --release` additionally:

- **verifies the golden fixtures** against `golden.sha256` (see below);
- builds the core library in the release configuration;
- builds and runs the test suite (`smtplib_tests`);
- builds and runs the examples (`smtplib_examples`).

```sh
cd tools/check_smtplib && alr build && ./bin/check_smtplib --release
```

A non-zero exit means at least one gate failed; the tool prints each failure.
The tool is Ada-only: it invokes only `alr` (and, for `--prove`, `gnatprove`) and
hashes through `cryptolib` — never `openssl`, `sha256sum`, `base64`, or any shell
utility.

### Golden-fixture workflow

The byte-exact serializer golden outputs (`tests/fixtures/mime/*.eml`) are
**never silently regenerated**. Their SHA-256 checksums are recorded in
[`tests/fixtures/golden.sha256`](../../smtplib_tests/tests/fixtures/golden.sha256);
`--release` (and `--verify-golden`) recompute and compare them, so any drift
fails the gate. An intended change to a golden output is an explicit,
three-step action:

```sh
./bin/check_smtplib --propose-golden-update   # writes golden.sha256.proposed + a diff
# review the diff
./bin/check_smtplib --accept-golden-update     # promotes the new checksums
```

### Reproducible source manifest

`--write-manifest` produces a deterministic manifest of every tracked source
file with its `cryptolib` SHA-256, sorted by path, with no timestamps or
absolute paths, at [`docs/release/MANIFEST.sha256`](MANIFEST.sha256):

```sh
./bin/check_smtplib --manifest          # print to stdout (run twice → identical)
./bin/check_smtplib --write-manifest    # (re)write docs/release/MANIFEST.sha256
./bin/check_smtplib --verify-manifest   # recompute and compare to the committed file
```

Regenerate it whenever tracked source changes; it makes a release verifiable
without a full tarball. The **V1 acceptance matrix** —
[`docs/architecture/ACCEPTANCE.md`](../architecture/ACCEPTANCE.md) — maps every
invariant and every §64 acceptance item to its evidence and gate status.

### The full mandatory gate set (target)

The project's specification defines a broader mandatory gate set for a tagged
release — clean working tree, version consistency, full release-profile build,
the unit/component/state-machine/serialization/security/fault-injection/
concurrency suites, the deterministic fuzz corpus, GNATprove, style and public-API
documentation checks, dependency and license audits, fixture-provenance
verification, a documentation build, package-content verification, invariant- and
acceptance-matrix verification, reproducibility verification, archive verification,
checksums, and changelog verification. Live provider tests remain opt-in. These
are the target for the deferred public release; `check_smtplib` is the current,
runnable subset that guards day-to-day work.

## GNATprove proof gate

The tractable, self-contained computational units of the core are proved free of
run-time errors under `SPARK_Mode`. Reproduce from the crate root:

```sh
cd /home/bent/Projekte/Ada/smtplib
alr exec -- gnatprove -P spark_smtplib.gpr --level=2 --report=all
```

or, equivalently, through the release tool (opt-in, independent of `--release`):

```sh
cd tools/check_smtplib && alr build && ./bin/check_smtplib --prove
```

Result at `--level=2`: **515 checks proved, 0 unproved, 0 justified** (64
flow-proved, 451 discharged by the provers). GNATprove discharges Absence of
Run-Time Errors (no overflow, range, index, or division error) plus the analysed
subprograms' own `Pre`/`Post` contracts, with no `pragma Annotate` justifications.
The proof targets are the `SPARK_Mode => On` subprograms of these units:

| Unit | Proven subprograms |
|------|--------------------|
| `Smtplib.Internal.Codecs` | `Is_Hex_Digit`, `Hex_Value` |
| `Smtplib.Internal.Codecs.Base64` | whole package: exact-size `Encoded_Length`, one-shot `Encode` / `Decode` / `Is_Valid` / `Decoded_Length`, and the streaming encoder/decoder (`Update_Encode`, `Finish_Encode`, `Update_Decode`, `Finish_Decode`, bounds) |
| `Smtplib.Internal.Codecs.Quoted_Printable` | whole package: `Encode`, the streaming encoder (with its exact carry accounting), `Is_Valid` / `Decoded_Length` / `Decode`, and the streaming decoder |
| `Smtplib.Protocol_Replies` | `Classify`, `Is_Digit`, `Digit_Value`, `Parse_Enhanced` (the reply classification / enhanced-status / digit scanners) |
| `Smtplib.Capabilities` | `Canonical`, `Ascii_Upper`, `Equal_Fold`, `Recognize` (the ASCII-fold capability keyword matcher) |
| `Smtplib.Protocol.Data` | `Transform_Byte` (the per-octet dot-transparency / CRLF-canonicalization core, invariant SER-003) |
| `Smtplib.Protocol.State_Machine` | `Project`, `Evaluate` and its helpers `Evaluate_Command` / `Evaluate_Reply` / `Evaluate_Signal` / `Go` / `Reject` (the central transition validator, invariant SMTP-001) |

`spark_smtplib.gpr` is a proof-only project: it compiles exactly these units, the
SPARK-friendly foundational dependency specs they name (`Smtplib` root, `Text`,
`Errors`, `Results`, `Limits`, `Protocol`), and a single SPARK stub in
`spark_stubs/` for the one non-SPARK dependency spec a proven unit references
(`Smtplib.Protocol.Commands`, whose real spec pulls in the address/network
closure; the state machine needs only its `Verb` enumeration). The stub is
compiled only by this project; every normal `alr build` uses the real packages
in `src/` and is unaffected.

**Scope, honestly stated.** `Capabilities`, `Protocol_Replies`, `Protocol.Data`,
and `Protocol.State_Machine` are only partially in SPARK by design (the surgical
`SPARK_Mode => On` discipline): their pure computational subprograms are proven,
while the surrounding I/O-driving and error-constructing code -- `Parse`,
`New_Parser`/`Feed`/`Complete_Line`, `Feed`/`Finish` on the DATA transformer,
`Step`/`To_Error` -- is ordinary code that constructs structured `Errors`/
`Results` values, drives octet sinks, and stores bounded strings, and is not
annotated for SPARK, so it is outside the proof. No subprogram is marked
`SPARK_Mode => Off` to dodge a check. Real callers pass small, bounded buffers;
the proof adds tight length preconditions to the size arithmetic so the exact-
and upper-bound size computations are provably overflow-free, and these
preconditions hold for every in-tree caller.

Two accommodations are recorded openly rather than hidden:

- The quoted-printable one-shot `Encode` proves Absence of Run-Time Errors, but
  its *functional* postcondition asserting `Longest_Line (Result) <= Max_Line`
  (that no encoded line exceeds 76 octets) is not discharged: proving it is full
  line-length accounting over the encoder's soft-break logic, out of reach at
  this level. That contract was therefore removed from the spec rather than left
  as a silent unproved obligation; the line-length property remains covered by
  unit tests (`MIME-QP-004`, `MIME-QP-005`) and the fuzz property
  "quoted-printable obeys line limits". Every other functional contract in the
  codecs (exact base64 output lengths, streaming carry accounting) is proven.
- The three base64 streaming procedures use a `pragma Assume` for a
  language-guaranteed fact GNATprove would not propagate for an `out` array
  parameter under `Relaxed_Initialization` (`Output'First >= 1`, and
  `Output'Last >= Output'First - 1`) — both are theorems of the `Positive` index
  subtype and the definition of array length, not justifications of a real check.

These are the only two places the proof is not a straight discharge; both are
disclosed here and, for `REL-001`, in the invariant registry.

## Reproducibility guide

Determinism is designed in, which makes reproducible releases achievable:

- **Deterministic serialization** — the same finalized message and profile
  always yield byte-identical output; the plan carries a stable fingerprint
  (invariant SER-001). Date, Message-ID, and MIME boundaries are frozen at
  finalization from injected providers, never from an ambient clock or random
  source (MIME-003).
- **No ambient state** — the foundation is Pure/Preelaborate with no library-level
  mutable state (CORE-002); every external input is injected.
- **Offline, deterministic tests** — every suite runs against scripted doubles
  with a fixed clock and a deterministic random source, so a green run is
  reproducible.
- **Ada-only tooling** — the gate depends on no shell utility, so it behaves the
  same across environments given the same Alire-managed toolchain.

For a release archive, normalize timestamps and file ordering and record
checksums so the archive is bit-reproducible where the platform permits.

## Contribution and security policy

- Contributions: [`CONTRIBUTING.md`](../../CONTRIBUTING.md).
- Reporting a vulnerability: [`SECURITY.md`](../../SECURITY.md).
